//! Native machine owner. Holds the thread-affine lock for the entire
//! protected capture lifetime; neither Drop nor cancellation releases WFP.
use super::{
    denied, install,
    journal::{MachineJournal, Record},
    observe,
    registrar::WindowsRegistrar,
    release, Observation,
};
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

pub struct MachineOwner {
    journal: MachineJournal,
    _mode: crate::windows_mode::ModeLease,
    record: Record,
    registrar: Arc<WindowsRegistrar>,
    capture: OwnedCapture,
    ring: Option<Ring>,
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
    pub unsafe fn prepare(
        driver: Driver,
        image: &Path,
        physical: PhysicalInterface,
        expected: [u8; 32],
        control: &[SocketAddr],
    ) -> io::Result<Self> {
        super::continuity::arm()?;
        WindowsRegistrar::check_service_image(image)?;
        physical.verify()?;
        check_pool_conflicts(None)?;
        let mode = crate::windows_mode::ModeLease::machine()?;
        let journal = MachineJournal::acquire()?;
        if journal.read()?.is_some() {
            return Err(denied());
        }
        if !super::continuity::live() {
            return Err(denied());
        }
        let mut record = journal.begin(expected)?;
        install(record.guard())?;
        let registrar = Arc::new(unsafe {
            WindowsRegistrar::for_verified_service(
                record.guard().clone(),
                physical,
                image,
                control,
            )?
        });
        registrar.authorize_link_control()?;
        let adapter = driver.create_adapter(record.adapter_guid())?;
        record = journal.record_capture(&record)?;
        let capture = OwnedCapture::new(&adapter)?;
        let guarded = || registrar.verify_live().is_ok();
        capture.install_addresses(guarded)?;
        capture.install_routes(guarded)?;
        capture.install_dns(guarded)?;
        let ring = adapter.start()?;
        capture.verify_ring(&ring)?;
        registrar.authorize_capture(&record, &capture, &ring)?;
        if journal.read()?.as_ref() != Some(&record) || registrar.verify_live().is_err() {
            return Err(denied());
        }
        Ok(Self {
            journal,
            _mode: mode,
            record,
            registrar,
            capture,
            ring: Some(ring),
        })
    }

    pub(crate) fn parts(
        &mut self,
    ) -> io::Result<(&mut Ring, &OwnedCapture, Arc<WindowsRegistrar>)> {
        if self.journal.read()?.as_ref() != Some(&self.record) {
            return Err(denied());
        }
        let ring = self.ring.as_mut().ok_or_else(denied)?;
        self.capture.verify_ring(ring)?;
        self.registrar.verify_live()?;
        Ok((ring, &self.capture, self.registrar.clone()))
    }

    /// Only explicit Disconnect may call this, after the actor has stopped
    /// and all carrier work has drained. SCM STOP/SHUTDOWN is not release.
    pub(crate) fn release(mut self) -> io::Result<()> {
        self.registrar.revoke()?;
        if self.journal.read()?.as_ref() != Some(&self.record) {
            return Err(denied());
        }
        let guard = || {
            super::continuity::live()
                && matches!(observe(self.record.guard()), Ok(Observation::Exact))
        };
        if !guard() {
            return Err(denied());
        }
        self.capture.cleanup(guard)?;
        drop(self.ring.take());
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
                    &self.journal,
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
        let authorized = self.journal.authorize_release(&self.record)?;
        if !guard() {
            return Err(denied());
        }
        release(authorized.guard())?;
        self.journal.finish(&authorized)
    }
}
impl Drop for MachineOwner {
    fn drop(&mut self) {
        let _ = self.registrar.revoke();
        // Owned Wintun handle closes on Drop. Persistent Guard and journal
        // remain; unexpected termination never becomes direct fallback.
    }
}
