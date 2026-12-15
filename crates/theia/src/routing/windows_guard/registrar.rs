//! Dynamic WFP carrier registrar for the protected machine service.
use super::identity::SERVICE_SID;
use super::journal::{Phase, Record};
use super::link_control::LinkControl;
use super::permit::{
    valid_local, verify, with_capture_filter, with_filter, Identity, Tuple, MAX_BLOB,
};
use super::{
    check, denied, fresh, guid, inspect, same, Allocated, Engine, GuardPlan, Key, Observation,
    Security,
};
use crate::{
    net::address::allowed_destination,
    routing::{
        carrier_socket::{Lease, Registrar},
        windows_carrier::{verify_carrier_socket, PhysicalInterface},
        wintun::{capture::OwnedCapture, Ring},
    },
};
use ring::rand::SystemRandom;
use std::{
    collections::{HashMap, HashSet},
    io,
    net::SocketAddr,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawSocket, FromRawSocket, OwnedSocket},
    },
    path::Path,
    ptr,
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::net::{TcpSocket, UdpSocket};
use windows_sys::Win32::{
    Foundation::{SetHandleInformation, FWP_E_FILTER_NOT_FOUND, HANDLE, HANDLE_FLAG_INHERIT},
    NetworkManagement::WindowsFilteringPlatform::*,
    Networking::WinSock::{
        WSADuplicateSocketW, WSAGetLastError, WSASocketW, FROM_PROTOCOL_INFO, INVALID_SOCKET,
        WSAPROTOCOL_INFOW, WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED,
    },
    Security::{
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
        },
        CheckTokenMembership, GetSecurityDescriptorLength,
    },
    System::Threading::GetCurrentProcessId,
};

const MAX_PERMITS: usize = 256;

// Fixed failure stages, once per stage per process. Preserve the exact
// io::Error (including OS code) without logging sockets or identities.
fn carrier_stage<T>(bit: u32, stage: &'static str, result: io::Result<T>) -> io::Result<T> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEEN: AtomicU32 = AtomicU32::new(0);
    if let Err(error) = &result {
        let mask = 1u32 << bit;
        if SEEN.fetch_or(mask, Ordering::Relaxed) & mask == 0 {
            crate::diag!(
                Error,
                "tun_runtime",
                "stage_failed",
                "stage" = crate::diagnostics::Value::Label(stage),
                "os_code" = crate::diagnostics::Value::Count(u64::from(
                    error.raw_os_error().unwrap_or(0) as u32
                ))
            );
        }
    }
    result
}

impl Identity {
    fn current(verified_image: &Path) -> io::Result<Self> {
        if crate::windows_control::current_user_sid().map_err(|_| denied())? != "S-1-5-18"
            || !verified_image.is_absolute()
        {
            return Err(denied());
        }
        let current = std::env::current_exe()?;
        if std::fs::canonicalize(&current)? != std::fs::canonicalize(verified_image)? {
            return Err(denied());
        }
        let wide: Vec<u16> = SERVICE_SID.encode_utf16().chain([0]).collect();
        let mut sid = Security(ptr::null_mut());
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid.0) } == 0 || sid.0.is_null() {
            return Err(denied());
        }
        let mut member = 0;
        if unsafe { CheckTokenMembership(ptr::null_mut(), sid.0, &mut member) } == 0 || member == 0
        {
            return Err(denied());
        }
        Self::for_app_sid(&current, SERVICE_SID)
    }

    pub(super) fn for_app_sid(image: &Path, service_sid: &str) -> io::Result<Self> {
        // FWP_ACTRL_MATCH_FILTER = 1; match the exact service SID.
        let sddl: Vec<u16> = format!("D:P(A;;0x1;;;{service_sid})")
            .encode_utf16()
            .chain([0])
            .collect();
        let mut descriptor = Security(ptr::null_mut());
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor.0,
                ptr::null_mut(),
            )
        } == 0
            || descriptor.0.is_null()
        {
            return Err(denied());
        }
        let len = unsafe { GetSecurityDescriptorLength(descriptor.0) } as usize;
        if !(1..=MAX_BLOB).contains(&len) {
            return Err(denied());
        }
        let user = unsafe { std::slice::from_raw_parts(descriptor.0.cast::<u8>(), len) }.to_vec();
        let mut wide: Vec<u16> = image.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(denied());
        }
        wide.push(0);
        let mut app = Allocated::<FWP_BYTE_BLOB>::empty();
        check(unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut app.0) })?;
        let raw = app.as_ref()?;
        if raw.data.is_null() || !(1..=MAX_BLOB).contains(&(raw.size as usize)) {
            return Err(denied());
        }
        Ok(Self {
            app: unsafe { std::slice::from_raw_parts(raw.data, raw.size as usize) }.to_vec(),
            user,
        })
    }
}

// Hold the same kernel socket object until its filters are gone. Generic
// DuplicateHandle is not the Winsock socket duplication API.
fn retain_socket(socket: &impl AsRawSocket) -> io::Result<OwnedSocket> {
    carrier_stage(
        8,
        "carrier_retain_original_verify",
        verify_carrier_socket(socket),
    )?;
    let mut info = WSAPROTOCOL_INFOW::default();
    if unsafe {
        WSADuplicateSocketW(
            socket.as_raw_socket() as usize,
            GetCurrentProcessId(),
            &mut info,
        )
    } != 0
    {
        return carrier_stage(
            9,
            "carrier_duplicate_info",
            Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() })),
        );
    }
    let raw = unsafe {
        WSASocketW(
            FROM_PROTOCOL_INFO,
            FROM_PROTOCOL_INFO,
            FROM_PROTOCOL_INFO,
            &info,
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if raw == INVALID_SOCKET {
        return carrier_stage(
            10,
            "carrier_duplicate_open",
            Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() })),
        );
    }
    let duplicate = unsafe { OwnedSocket::from_raw_socket(raw as _) };
    // Preserve the non-inheritance invariant even if the provider does
    // not apply the requested creation flag to a duplicated descriptor.
    // The full independent verification still follows this operation.
    if unsafe { SetHandleInformation(raw as HANDLE, HANDLE_FLAG_INHERIT, 0) } == 0 {
        return carrier_stage(
            11,
            "carrier_duplicate_no_inherit",
            Err(io::Error::last_os_error()),
        );
    }
    carrier_stage(
        12,
        "carrier_duplicate_verify",
        verify_carrier_socket(&duplicate),
    )?;
    Ok(duplicate)
}

struct Entry {
    tuple: Tuple,
    keys: [Key; 2],
    _socket: OwnedSocket,
}
// Every use of this WFP session is serialized by the State mutex.
// A transaction begins and ends on the same thread.
struct Dynamic(Engine);
unsafe impl Send for Dynamic {}
struct CapturePermits {
    luid: u64,
    keys: [Key; 8],
}
struct State {
    engine: Option<Dynamic>,
    retired: bool,
    next: u64,
    live: HashMap<u64, Entry>,
    capture: Option<CapturePermits>,
    link: Option<LinkControl>,
    // Set only after owned adapter/routes/DNS have been installed.
    network_epoch: Option<u64>,
}
impl State {
    fn check_continuity(&mut self) -> io::Result<()> {
        self.check_observation(super::continuity::live(), crate::network_scope::generation)
    }

    fn check_observation(
        &mut self,
        continuity: bool,
        generation: impl FnOnce() -> Option<u64>,
    ) -> io::Result<()> {
        let network_live = self
            .network_epoch
            .is_none_or(|epoch| generation() == Some(epoch));
        self.require_continuity(continuity && network_live)
    }

    fn require_continuity(&mut self, live: bool) -> io::Result<()> {
        if !live {
            self.retire()?;
            return Err(denied());
        }
        if self.retired {
            return Err(denied());
        }
        Ok(())
    }

    fn retire(&mut self) -> io::Result<()> {
        self.retired = true;
        if let Some(engine) = self.engine.as_mut() {
            engine.0.close()?;
        }
        self.engine = None;
        self.live.clear();
        self.capture = None;
        self.link = None;
        self.network_epoch = None;
        Ok(())
    }
}
impl Drop for State {
    fn drop(&mut self) {
        if self.retire().is_err() {
            // Unknown close outcome: reserve the endpoints until process
            // exit rather than allowing a stale tuple to be reused.
            std::mem::forget(std::mem::take(&mut self.live));
        }
    }
}
struct Inner {
    plan: GuardPlan,
    identity: Identity,
    physical: PhysicalInterface,
    control: HashSet<SocketAddr>,
    state: Mutex<State>,
}
impl Inner {
    fn lock(&self) -> io::Result<MutexGuard<'_, State>> {
        match self.state.lock() {
            Ok(state) => Ok(state),
            Err(poisoned) => {
                let mut state = poisoned.into_inner();
                let _ = state.retire();
                Err(denied())
            }
        }
    }
    fn remove(&self, id: u64) -> io::Result<()> {
        let mut state = self.lock()?;
        if state.retired || !state.live.contains_key(&id) {
            return Ok(());
        }
        let result = (|| {
            let engine = &state.engine.as_ref().ok_or_else(denied)?.0;
            let entry = state.live.get(&id).ok_or_else(denied)?;
            let tx = engine.transaction(false)?;
            for (i, key) in entry.keys.iter().copied().enumerate() {
                with_filter(
                    &self.plan,
                    &self.identity,
                    entry.tuple,
                    key,
                    i == 1,
                    |expected| {
                        verify(engine, &self.plan, expected)?;
                        check(unsafe { FwpmFilterDeleteByKey0(engine.0, &expected.filterKey) })
                    },
                )?;
            }
            tx.commit()?;
            let tx = engine.transaction(true)?;
            for key in entry.keys {
                let mut found = Allocated::<FWPM_FILTER0>::empty();
                let status = unsafe { FwpmFilterGetByKey0(engine.0, &guid(key), &mut found.0) };
                if status != FWP_E_FILTER_NOT_FOUND as u32 {
                    return Err(denied());
                }
            }
            tx.commit()
        })();
        if let Err(error) = result {
            state.retire()?;
            return Err(error);
        }
        state.live.remove(&id);
        Ok(())
    }
}

struct Permit {
    inner: Arc<Inner>,
    id: u64,
}
impl Drop for Permit {
    fn drop(&mut self) {
        let _ = self.inner.remove(self.id);
    }
}

/// Owner-side WFP socket factory adapter. It is not a service, IPC endpoint
/// or product readiness claim. TUN and link-control permits are separate.
pub struct WindowsRegistrar {
    inner: Arc<Inner>,
}

impl WindowsRegistrar {
    pub(super) fn check_service_image(image: &Path) -> io::Result<()> {
        Identity::current(image).map(|_| ())
    }

    /// # Safety
    /// The caller attests protected installation ancestry, executable and
    /// service configuration. The plan is the current durable pending
    /// journal. The control endpoints are the applied protected DoH pins.
    pub unsafe fn for_verified_service(
        plan: GuardPlan,
        physical: PhysicalInterface,
        verified_image: &Path,
        control: &[SocketAddr],
    ) -> io::Result<Self> {
        plan.validate()?;
        if !super::continuity::live() {
            return Err(denied());
        }
        physical.verify()?;
        if control.is_empty()
            || control.len() > 8
            || control.iter().any(|peer| {
                peer.port() != 443 || !allowed_destination(peer.ip(), false) || !valid_local(*peer)
            })
        {
            return Err(denied());
        }
        let identity = Identity::current(verified_image)?;
        let engine = Engine::open_with_flags(FWPM_SESSION_FLAG_DYNAMIC)?;
        {
            let tx = engine.transaction(true)?;
            if inspect(&engine, &plan)? != Observation::Exact {
                return Err(denied());
            }
            tx.commit()?;
        }
        if !super::continuity::live() {
            return Err(denied());
        }
        Ok(Self {
            inner: Arc::new(Inner {
                plan,
                identity,
                physical,
                control: control.iter().copied().collect(),
                state: Mutex::new(State {
                    engine: Some(Dynamic(engine)),
                    retired: false,
                    next: 0,
                    live: HashMap::new(),
                    capture: None,
                    link: None,
                    network_epoch: None,
                }),
            }),
        })
    }
    /// Admit only the OS DHCP client on the pinned NIC, to its observed
    /// DHCP server or fixed local discovery destination. No DNS exception.
    pub fn authorize_link_control(&self) -> io::Result<()> {
        self.inner.physical.verify()?;
        let link = LinkControl::new(self.inner.physical)?;
        let mut state = self.inner.lock()?;
        state.check_continuity()?;
        if state.link.is_some() {
            return Err(denied());
        }
        let result = (|| {
            let engine = &state.engine.as_ref().ok_or_else(denied)?.0;
            let tx = engine.transaction(false)?;
            if inspect(engine, &self.inner.plan)? != Observation::Exact {
                return Err(denied());
            }
            link.install(engine, &self.inner.plan)?;
            tx.commit()?;
            let tx = engine.transaction(true)?;
            link.verify(engine, &self.inner.plan)?;
            tx.commit()?;
            self.inner.physical.verify()
        })();
        if let Err(error) = result {
            state.retire()?;
            return Err(error);
        }
        state.link = Some(link);
        state.check_continuity()
    }

    /// Called only after owned route and DNS readback, on the exact ring
    /// and journaled GUID/LUID/index. All user capture permits are
    /// dynamic and disappear with the same session as carrier permits.
    pub fn authorize_capture(
        &self,
        record: &Record,
        capture: &OwnedCapture,
        ring: &Ring,
        settled_epoch: u64,
    ) -> io::Result<()> {
        use crate::diagnostics::io_stage;

        io_stage("tun_owner", "capture_admission_record", || {
            if record.phase() != Phase::Pending
                || record.guard() != &self.inner.plan
                || !same(record.adapter_guid(), *ring.guid())
            {
                return Err(denied());
            }
            Ok(())
        })?;
        io_stage("tun_owner", "capture_admission_ring", || {
            capture.verify_ring(ring)
        })?;
        let luid = unsafe { ring.luid().Value };
        let index = io_stage("tun_owner", "capture_admission_index", || {
            ring.interface_index()
        })?;
        io_stage("tun_owner", "capture_admission_binding", || {
            if luid == self.inner.physical.luid() || !record.recorded_capture_matches(luid, index) {
                return Err(denied());
            }
            Ok(())
        })?;
        io_stage("tun_owner", "capture_admission_observed", || {
            if record.observed_capture()?.is_none() {
                return Err(denied());
            }
            Ok(())
        })?;
        let mut state = io_stage("tun_owner", "capture_admission_lock", || self.inner.lock())?;
        io_stage("tun_owner", "capture_admission_continuity_before", || {
            state.check_continuity()
        })?;
        io_stage("tun_owner", "capture_admission_state", || {
            if state.capture.is_some() || state.network_epoch.is_some() {
                return Err(denied());
            }
            Ok(())
        })?;
        // Subscribe before the final native transaction and bracket it with
        // the same OS generation. Unknown/delayed topology changes fail closed.
        let epoch = io_stage("tun_owner", "capture_admission_epoch", || {
            let current = crate::network_scope::generation().ok_or_else(denied)?;
            if current != settled_epoch {
                return Err(denied());
            }
            Ok(current)
        })?;
        let rng = SystemRandom::new();
        let mut keys = [[0; 16]; 8];
        for key in &mut keys {
            *key = fresh(&rng)?;
        }
        if keys.iter().copied().collect::<HashSet<_>>().len() != keys.len() {
            return Err(denied());
        }
        let result = (|| {
            let engine = &state.engine.as_ref().ok_or_else(denied)?.0;
            let security = io_stage("tun_owner", "capture_admission_security", Security::new)?;
            let tx = io_stage("tun_owner", "capture_admission_write_begin", || {
                engine.transaction(false)
            })?;
            io_stage("tun_owner", "capture_admission_guard_before", || {
                if inspect(engine, &self.inner.plan)? != Observation::Exact {
                    return Err(denied());
                }
                Ok(())
            })?;
            for (i, key) in keys.into_iter().enumerate() {
                with_capture_filter(&self.inner.plan, luid, key, i, |rule| {
                    io_stage("tun_owner", "capture_admission_filter_add", || {
                        check(unsafe {
                            FwpmFilterAdd0(engine.0, rule, security.0, ptr::null_mut())
                        })
                    })?;
                    io_stage("tun_owner", "capture_admission_filter_readback", || {
                        verify(engine, &self.inner.plan, rule)
                    })
                })?;
            }
            io_stage("tun_owner", "capture_admission_write_commit", || {
                tx.commit()
            })?;
            let tx = io_stage("tun_owner", "capture_admission_read_begin", || {
                engine.transaction(true)
            })?;
            io_stage("tun_owner", "capture_admission_guard_after", || {
                if inspect(engine, &self.inner.plan)? != Observation::Exact {
                    return Err(denied());
                }
                Ok(())
            })?;
            for (i, key) in keys.into_iter().enumerate() {
                with_capture_filter(&self.inner.plan, luid, key, i, |rule| {
                    io_stage("tun_owner", "capture_admission_filter_committed", || {
                        verify(engine, &self.inner.plan, rule)
                    })
                })?;
            }
            io_stage("tun_owner", "capture_admission_read_commit", || tx.commit())?;
            io_stage("tun_owner", "capture_admission_ring_after", || {
                capture.verify_ring(ring)
            })
        })();
        if let Err(error) = result {
            io_stage("tun_owner", "capture_admission_retire", || state.retire())?;
            return Err(error);
        }
        state.capture = Some(CapturePermits { luid, keys });
        state.network_epoch = Some(epoch);
        io_stage("tun_owner", "capture_admission_continuity_after", || {
            state.check_continuity()
        })
    }

    fn register(
        &self,
        socket: &impl AsRawSocket,
        local: SocketAddr,
        peer: SocketAddr,
        protocol: u8,
    ) -> io::Result<Lease> {
        let tuple = Tuple {
            local,
            peer,
            protocol,
            luid: self.inner.physical.luid(),
        };
        carrier_stage(0, "carrier_tuple", tuple.validate())?;
        carrier_stage(
            1,
            "carrier_physical_pin",
            self.inner.physical.pin_socket(socket, peer, local),
        )?;
        let retained = carrier_stage(2, "carrier_retain_socket", retain_socket(socket))?;
        let mut state = carrier_stage(3, "carrier_lock", self.inner.lock())?;
        carrier_stage(4, "carrier_continuity", state.check_continuity())?;
        if state.live.len() >= MAX_PERMITS
            || state
                .live
                .values()
                .any(|entry| entry.tuple.local == local && entry.tuple.protocol == protocol)
        {
            return carrier_stage(5, "carrier_capacity_or_duplicate", Err(denied()));
        }
        let id = state.next.checked_add(1).ok_or_else(denied)?;
        state.next = id;
        let rng = SystemRandom::new();
        let keys = [fresh(&rng)?, fresh(&rng)?];
        if keys[0] == keys[1] {
            return Err(denied());
        }
        // Retain the endpoint before committing: uncertainty cannot free
        // the local port while a permit may exist.
        state.live.insert(
            id,
            Entry {
                tuple,
                keys,
                _socket: retained,
            },
        );
        let result = (|| {
            let engine = &state.engine.as_ref().ok_or_else(denied)?.0;
            let security = Security::new()?;
            let tx = engine.transaction(false)?;
            if inspect(engine, &self.inner.plan)? != Observation::Exact {
                return Err(denied());
            }
            for (i, key) in keys.into_iter().enumerate() {
                with_filter(
                    &self.inner.plan,
                    &self.inner.identity,
                    tuple,
                    key,
                    i == 1,
                    |rule| {
                        check(unsafe {
                            FwpmFilterAdd0(engine.0, rule, security.0, ptr::null_mut())
                        })?;
                        verify(engine, &self.inner.plan, rule)
                    },
                )?;
            }
            tx.commit()?;
            let tx = engine.transaction(true)?;
            if inspect(engine, &self.inner.plan)? != Observation::Exact {
                return Err(denied());
            }
            for (i, key) in keys.into_iter().enumerate() {
                with_filter(
                    &self.inner.plan,
                    &self.inner.identity,
                    tuple,
                    key,
                    i == 1,
                    |rule| verify(engine, &self.inner.plan, rule),
                )?;
            }
            tx.commit()?;
            self.inner.physical.verify()
        })();
        if let Err(error) = carrier_stage(6, "carrier_wfp_transaction", result) {
            state.retire()?;
            return Err(error);
        }
        carrier_stage(7, "carrier_final_continuity", state.check_continuity())?;
        Ok(Lease::retain(Permit {
            inner: self.inner.clone(),
            id,
        }))
    }
    pub fn verify_live(&self) -> io::Result<()> {
        let mut state = self.inner.lock()?;
        state.check_continuity()?;
        let result = (|| {
            let engine = &state.engine.as_ref().ok_or_else(denied)?.0;
            let tx = engine.transaction(true)?;
            if inspect(engine, &self.inner.plan)? != Observation::Exact {
                return Err(denied());
            }
            if let Some(link) = &state.link {
                link.verify(engine, &self.inner.plan)?;
            }
            if let Some(capture) = &state.capture {
                for (i, key) in capture.keys.into_iter().enumerate() {
                    with_capture_filter(&self.inner.plan, capture.luid, key, i, |rule| {
                        verify(engine, &self.inner.plan, rule)
                    })?;
                }
            }
            tx.commit()?;
            self.inner.physical.verify()
        })();
        if let Err(error) = result {
            state.retire()?;
            return Err(error);
        }
        state.check_continuity()
    }
    pub fn revoke(&self) -> io::Result<()> {
        self.inner.lock()?.retire()
    }
}
impl Drop for WindowsRegistrar {
    fn drop(&mut self) {
        let _ = self.revoke();
    }
}
impl Registrar for WindowsRegistrar {
    fn tcp(&self, socket: &TcpSocket, peer: SocketAddr) -> io::Result<Lease> {
        self.register(socket, socket.local_addr()?, peer, 6)
    }
    fn udp(&self, socket: &UdpSocket, peer: SocketAddr) -> io::Result<Lease> {
        self.register(socket, socket.local_addr()?, peer, 17)
    }
    fn control_tcp(&self, socket: &TcpSocket, peer: SocketAddr) -> io::Result<Lease> {
        if !self.inner.control.contains(&peer) {
            return Err(denied());
        }
        self.tcp(socket, peer)
    }
    fn source(&self, peer: SocketAddr) -> io::Result<SocketAddr> {
        self.inner.lock()?.check_continuity()?;
        self.inner.physical.source(peer)
    }
    fn with_udp_migration(
        &self,
        old: SocketAddr,
        candidate: Option<SocketAddr>,
        peer: SocketAddr,
        verified: &mut dyn FnMut(),
    ) -> io::Result<()> {
        let mut state = self.inner.lock()?;
        state.check_continuity()?;
        // A setup-time registrar without an installed network epoch
        // is not a live migration authority.
        if state.network_epoch.is_none()
            || candidate.is_some_and(|local| local == old || local.ip() != old.ip())
        {
            return Err(denied());
        }
        let mut expected = old;
        expected.set_port(0);
        if self.inner.physical.source(peer)? != expected {
            return Err(denied());
        }
        let engine = &state.engine.as_ref().ok_or_else(denied)?.0;
        let tx = engine.transaction(true)?;
        if inspect(engine, &self.inner.plan)? != Observation::Exact {
            return Err(denied());
        }
        for local in std::iter::once(old).chain(candidate) {
            let entry = state
                .live
                .values()
                .find(|entry| {
                    entry.tuple.local == local
                        && entry.tuple.peer == peer
                        && entry.tuple.protocol == 17
                        && entry.tuple.luid == self.inner.physical.luid()
                })
                .ok_or_else(denied)?;
            for (i, key) in entry.keys.iter().copied().enumerate() {
                with_filter(
                    &self.inner.plan,
                    &self.inner.identity,
                    entry.tuple,
                    key,
                    i == 1,
                    |rule| verify(engine, &self.inner.plan, rule),
                )?;
            }
        }
        tx.commit()?;
        self.inner.physical.verify()?;
        state.check_continuity()?;
        // Keep the registrar state lock until the synchronous handoff
        // fence completes. Lease destruction must happen outside this lock.
        verified();
        drop(state);
        Ok(())
    }
    fn retire(&self) -> io::Result<()> {
        self.revoke()
    }
}

#[cfg(test)]
mod continuity_tests {
    use super::*;

    #[tokio::test]
    async fn native_exclusive_tcp_socket_retention_survives_original_drop() {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let address: SocketAddr = address.parse().unwrap();
            let socket = if address.is_ipv4() {
                TcpSocket::new_v4().unwrap()
            } else {
                TcpSocket::new_v6().unwrap()
            };
            crate::routing::windows_carrier::prepare_carrier_tcp(&socket).unwrap();
            socket.bind(address).unwrap();
            let local = socket.local_addr().unwrap();
            assert_ne!(local.port(), 0);
            let retained = retain_socket(&socket).unwrap();
            verify_carrier_socket(&retained).unwrap();
            // Independently read the retained descriptor's inheritance
            // flag rather than trusting the creation flag.
            let mut handle_flags = 0u32;
            assert_ne!(
                unsafe {
                    windows_sys::Win32::Foundation::GetHandleInformation(
                        retained.as_raw_socket() as usize as HANDLE,
                        &mut handle_flags,
                    )
                },
                0
            );
            assert_eq!(handle_flags & HANDLE_FLAG_INHERIT, 0);
            drop(socket);
            // The retained reference must still own the bound endpoint.
            let conflict = if address.is_ipv4() {
                TcpSocket::new_v4().unwrap()
            } else {
                TcpSocket::new_v6().unwrap()
            };
            crate::routing::windows_carrier::prepare_carrier_tcp(&conflict).unwrap();
            assert!(conflict.bind(local).is_err());
            drop(retained);
            let replacement = if address.is_ipv4() {
                TcpSocket::new_v4().unwrap()
            } else {
                TcpSocket::new_v6().unwrap()
            };
            crate::routing::windows_carrier::prepare_carrier_tcp(&replacement).unwrap();
            replacement.bind(local).unwrap();
        }
    }
    #[test]
    fn topology_change_or_observer_loss_retires_all_admission_permanently() {
        for changed in [Some(20), None] {
            let mut state = State {
                engine: None,
                retired: false,
                next: 7,
                live: HashMap::new(),
                capture: Some(CapturePermits {
                    luid: 42,
                    keys: [[1; 16]; 8],
                }),
                link: None,
                network_epoch: Some(19),
            };
            assert!(state.check_observation(true, || Some(19)).is_ok());
            assert!(state.check_observation(true, || changed).is_err());
            assert!(state.retired && state.capture.is_none() && state.network_epoch.is_none());
            assert!(state.check_observation(true, || Some(19)).is_err());
        }
    }

    #[test]
    fn uncertainty_retires_capture_and_prevents_re_admission() {
        let mut state = State {
            engine: None,
            retired: false,
            next: 7,
            live: HashMap::new(),
            capture: Some(CapturePermits {
                luid: 42,
                keys: [[1; 16]; 8],
            }),
            link: None,
            network_epoch: Some(19),
        };
        assert!(state.require_continuity(true).is_ok());
        assert!(state.require_continuity(false).is_err());
        assert!(state.retired);
        assert!(state.capture.is_none());
        assert!(state.network_epoch.is_none());
        assert!(state.live.is_empty());
        assert!(state.require_continuity(true).is_err());
    }
}
