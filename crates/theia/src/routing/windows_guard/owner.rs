//! Native machine owner. Holds the thread-affine lock for the entire
//! protected capture lifetime; neither Drop nor cancellation releases WFP.
use super::{
    denied, install,
    journal::{MachineJournal, Record},
    observe,
    registrar::WindowsRegistrar,
    release, Observation,
};
use crate::diagnostics::io_stage;
use crate::routing::wintun::{
    capture::{check_pool_conflicts, OwnedCapture},
    Driver, PhysicalInterface, Ring,
};
use std::{
    io,
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

// A stable epoch is a readiness condition, not an exemption from live
// revocation. A single observed transition restarts the entire window.
struct StableTopology {
    epoch: u64,
    since: Instant,
    deadline: Instant,
}

impl StableTopology {
    fn new(epoch: u64, now: Instant) -> Self {
        Self {
            epoch,
            since: now,
            deadline: now + Duration::from_secs(8),
        }
    }

    fn sample(&mut self, epoch: Option<u64>, now: Instant) -> io::Result<Option<u64>> {
        let epoch = epoch.ok_or_else(denied)?;
        if now >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if epoch != self.epoch {
            self.epoch = epoch;
            self.since = now;
        }
        Ok((now.duration_since(self.since) >= Duration::from_secs(3)).then_some(epoch))
    }
}

/// Reserve both cross-mode exclusion and the machine journal before
/// publishing a reviewed policy. Transfer this exact reservation into
/// the capture owner rather than releasing and reopening either lock.
pub(super) struct MachineReservation {
    journal: MachineJournal,
    _mode: crate::windows_mode::ModeLease,
}

impl MachineReservation {
    pub(super) fn acquire() -> io::Result<Self> {
        let mode = io_stage(
            "tun_owner",
            "mode_lease",
            crate::windows_mode::ModeLease::machine,
        )?;
        let journal = io_stage("tun_owner", "journal_acquire", MachineJournal::acquire)?;
        if journal.read()?.is_some() {
            return Err(denied());
        }
        Ok(Self {
            journal,
            _mode: mode,
        })
    }
}

pub struct MachineOwner {
    // Drop the ring and carrier resources before releasing the journal
    // and finally the cross-mode exclusion, including on error.
    ring: Option<Ring>,
    registrar: Arc<WindowsRegistrar>,
    capture: OwnedCapture,
    record: Record,
    reservation: MachineReservation,
}

impl MachineOwner {
    /// Prepare a single system ingress under the protected service token.
    /// No user target is contacted by this method. The caller has already
    /// validated the applied policy and explicit host-scope consent.
    ///
    /// # Safety
    /// The caller attests the protected service installation, driver
    /// provenance, trusted physical scope, and absence of conflicting
    /// external/proxy owners. A failed prepare retains durable intent and
    /// any installed baseline for offline recovery.
    pub(super) unsafe fn prepare(
        reservation: MachineReservation,
        driver: Driver,
        image: &Path,
        physical: PhysicalInterface,
        expected: [u8; 32],
        control: &[SocketAddr],
        cancelled: impl Fn() -> bool,
    ) -> io::Result<Self> {
        let preparing = || if cancelled() { Err(denied()) } else { Ok(()) };
        preparing()?;
        io_stage("tun_owner", "continuity_arm", super::continuity::arm)?;
        // Establish the OS topology observer before mutating any machine state.
        // Owned setup notifications are not a live admission epoch; the
        // registrar pins a fresh epoch only when capture becomes ready.
        crate::network_scope::generation().ok_or_else(denied)?;
        io_stage("tun_owner", "service_image", || {
            WindowsRegistrar::check_service_image(image)
        })?;
        io_stage("tun_owner", "physical_scope", || physical.verify())?;
        io_stage("tun_owner", "address_pool_conflicts", || {
            check_pool_conflicts(None)
        })?;
        let journal = &reservation.journal;
        io_stage("tun_owner", "journal_preflight", || {
            if journal.read()?.is_some() {
                return Err(denied());
            }
            Ok(())
        })?;
        io_stage("tun_owner", "continuity_preflight", || {
            if !super::continuity::live() {
                return Err(denied());
            }
            Ok(())
        })?;
        io_stage("tun_owner", "cancel_preflight", preparing)?;
        let mut record = io_stage("tun_owner", "journal_begin", || journal.begin(expected))?;
        // Once intent is durable, install the baseline before any capture
        // change. On cancellation thereafter retain journal/Guard for recovery.
        io_stage("tun_owner", "wfp_install", || install(record.guard()))?;
        preparing()?;
        let registrar = Arc::new(io_stage("tun_owner", "registrar_create", || unsafe {
            WindowsRegistrar::for_verified_service(record.guard().clone(), physical, image, control)
        })?);
        preparing()?;
        io_stage("tun_owner", "authorize_link_control", || {
            registrar.authorize_link_control()
        })?;
        preparing()?;
        let adapter = io_stage("tun_owner", "wintun_create_adapter", || {
            driver.create_adapter(record.adapter_guid())
        })?;
        record = io_stage("tun_owner", "journal_record_capture", || {
            journal.record_capture(&record)
        })?;
        preparing()?;
        let capture = io_stage("tun_owner", "capture_identity", || {
            OwnedCapture::new(&adapter)
        })?;
        let guarded = || !cancelled() && registrar.verify_live().is_ok();
        // Wintun's media link becomes usable with an active session.
        // Keep the durable intent and baseline Guard installed, but start
        // the ring before waiting for Windows address readiness (DAD).
        // No packet worker or capture/carrier admission starts here.
        if !guarded() {
            return Err(denied());
        }
        let ring = io_stage("tun_owner", "wintun_start_ring", || adapter.start())?;
        io_stage("tun_owner", "install_addresses", || {
            capture.install_addresses(guarded)
        })?;
        io_stage("tun_owner", "install_routes", || {
            capture.install_routes(guarded)
        })?;
        io_stage("tun_owner", "install_dns", || capture.install_dns(guarded))?;
        preparing()?;
        io_stage("tun_owner", "verify_ring", || capture.verify_ring(&ring))?;
        preparing()?;
        // Windows delivers topology notifications asynchronously after setup.
        // Settle only BEFORE publishing capture permits, while the baseline
        // Guard is armed. Never rebase an epoch of an admitted owner.
        let epoch = io_stage("tun_owner", "capture_topology_settle", || {
            let mut window = StableTopology::new(
                crate::network_scope::generation().ok_or_else(denied)?,
                Instant::now(),
            );
            loop {
                preparing()?;
                registrar.verify_live()?;
                capture.verify_ring(&ring)?;
                if let Some(epoch) =
                    window.sample(crate::network_scope::generation(), Instant::now())?
                {
                    return Ok(epoch);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        })?;
        preparing()?;
        crate::network_scope::report_notification_counts("capture_topology_settled");
        io_stage("tun_owner", "authorize_capture", || {
            registrar.authorize_capture(&record, &capture, &ring, epoch)
        })?;
        if cancelled()
            || journal.read()?.as_ref() != Some(&record)
            || registrar.verify_live().is_err()
        {
            return Err(denied());
        }
        Ok(Self {
            ring: Some(ring),
            registrar,
            capture,
            record,
            reservation,
        })
    }

    pub(crate) fn parts(
        &mut self,
    ) -> io::Result<(&mut Ring, &OwnedCapture, Arc<WindowsRegistrar>)> {
        if self.reservation.journal.read()?.as_ref() != Some(&self.record) {
            return Err(denied());
        }
        let ring = self.ring.as_mut().ok_or_else(denied)?;
        self.capture.verify_ring(ring)?;
        self.registrar.verify_live()?;
        Ok((ring, &self.capture, self.registrar.clone()))
    }

    /// Only explicit Disconnect may call this, after the actor has stopped
    /// and all carrier work has drained. SCM STOP/SHUTDOWN is not release.
    pub(crate) fn release(mut self, cancelled: impl Fn() -> bool) -> io::Result<()> {
        io_stage("tun_owner", "revoke_carriers", || self.registrar.revoke())?;
        if self.reservation.journal.read()?.as_ref() != Some(&self.record) {
            return Err(denied());
        }
        let guard = || {
            !cancelled()
                && super::continuity::live()
                && matches!(observe(self.record.guard()), Ok(Observation::Exact))
        };
        if !guard() {
            return Err(denied());
        }
        io_stage("tun_owner", "cleanup_capture", || {
            self.capture.cleanup(guard)
        })?;
        io_stage("tun_owner", "close_capture_ring", || {
            drop(self.ring.take());
            Ok(())
        })?;
        io_stage("tun_owner", "confirm_capture_absent", || {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !self.record.capture_absent()? {
                if !guard() {
                    return Err(denied());
                }
                if Instant::now() >= deadline {
                    // A failed WintunCloseAdapter can leave a residual device.
                    // Disconnect is already explicit; finish only exact owned
                    // cleanup with the same journal and retained Guard.
                    super::recovery::cleanup_capture(
                        &self.reservation.journal,
                        &self.record,
                        self.record.observed_capture()?,
                        crate::routing::wintun::device::DeviceKind::Installed,
                    )?;
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            if !guard() {
                return Err(denied());
            }
            Ok(())
        })?;
        let authorized = io_stage("tun_owner", "authorize_release", || {
            self.reservation.journal.authorize_release(&self.record)
        })?;
        if !guard() {
            return Err(denied());
        }
        // The release marker is durable, not permission to ignore a later
        // STOP. Recheck exact absence and cancellation before the WFP call.
        if !self.record.capture_absent()?
            || self.reservation.journal.read()?.as_ref() != Some(&authorized)
            || !guard()
        {
            return Err(denied());
        }
        io_stage("tun_owner", "wfp_release", || release(authorized.guard()))?;
        io_stage("tun_owner", "journal_finish", || {
            self.reservation.journal.finish(&authorized)
        })
    }
}
impl Drop for MachineOwner {
    fn drop(&mut self) {
        let _ = self.registrar.revoke();
        // Owned Wintun handle closes on Drop. Persistent Guard and journal
        // remain; unexpected termination never becomes direct fallback.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topology_readiness_requires_a_fresh_quiet_window() {
        let now = Instant::now();
        let mut window = StableTopology::new(1, now);
        let at = |ms| now + Duration::from_millis(ms);
        assert_eq!(window.sample(Some(1), at(2999)).unwrap(), None);
        assert_eq!(window.sample(Some(2), at(3000)).unwrap(), None);
        assert_eq!(window.sample(Some(2), at(5999)).unwrap(), None);
        assert_eq!(window.sample(Some(2), at(6000)).unwrap(), Some(2));
    }

    #[test]
    fn topology_readiness_does_not_extend_deadline_or_ignore_uncertainty() {
        let now = Instant::now();
        let mut window = StableTopology::new(1, now);
        let at = |ms| now + Duration::from_millis(ms);
        assert_eq!(window.sample(Some(2), at(2999)).unwrap(), None);
        assert_eq!(window.sample(Some(3), at(5998)).unwrap(), None);
        assert_eq!(
            window.sample(None, at(6000)).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            window.sample(Some(3), at(8000)).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
}
