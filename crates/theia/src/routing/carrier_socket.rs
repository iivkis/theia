//! Shared TCP/UDP socket factory and task-scoped native admission.
//! No process-wide or target-wide exclusion. Ordinary System Proxy has
//! no registrar or OS changes. Native callers retain the exact admission lease.
use std::{
    future::Future,
    io,
    net::SocketAddr,
    sync::{Arc, Weak},
};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};

#[derive(Default)]
pub(crate) struct Lease {
    _resource: Option<Box<dyn Send + Sync>>,
    udp_owner: Option<UdpOwner>,
}

struct UdpOwner {
    registrar: Weak<dyn Registrar>,
    local: SocketAddr,
    peer: SocketAddr,
}
impl Lease {
    #[cfg(any(
        target_os = "linux",
        all(target_os = "windows", target_arch = "x86_64")
    ))]
    pub(crate) fn retain<T: Send + Sync + 'static>(resource: T) -> Self {
        Self {
            _resource: Some(Box::new(resource)),
            udp_owner: None,
        }
    }
}

pub(crate) trait Registrar: Send + Sync {
    fn tcp(&self, socket: &TcpSocket, peer: SocketAddr) -> io::Result<Lease>;
    fn udp(&self, socket: &UdpSocket, peer: SocketAddr) -> io::Result<Lease>;
    /// Control traffic has a separate admission contract. Existing native
    /// registrars must explicitly opt in; a user-flow permit is not enough.
    fn control_tcp(&self, _socket: &TcpSocket, _peer: SocketAddr) -> io::Result<Lease> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
    /// Native owners may select an explicitly pinned physical route rather
    /// than the default route, which can point into a TUN.
    fn source(&self, peer: SocketAddr) -> io::Result<SocketAddr> {
        #[cfg(windows)]
        {
            windows_route_binding(peer)
                .map(|(source, _)| source)
                .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
        }
        #[cfg(not(windows))]
        {
            ordinary_source(peer)
        }
    }
    #[cfg(target_os = "linux")]
    fn udp_reply(&self, socket: &UdpSocket, peer: SocketAddr) -> io::Result<Lease> {
        self.udp(socket, peer)
    }
    /// Explicit opt-in for migration preparation and eventual handoff.
    /// The registrar must verify both owned tuples and authority, then
    /// invoke the synchronous callback while revocation is excluded.
    /// The callback must not re-enter the registrar or drop either lease.
    fn with_udp_migration(
        &self,
        _old: SocketAddr,
        _candidate: Option<SocketAddr>,
        _peer: SocketAddr,
        _verified: &mut dyn FnMut(),
    ) -> io::Result<()> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
    /// Permanently refuse new admission and revoke existing capabilities.
    /// This does not restore capture rules or authorize direct traffic.
    fn retire(&self) -> io::Result<()>;
}

tokio::task_local! { static CURRENT: Option<Arc<dyn Registrar>>; }

pub(crate) async fn scope<T>(
    registrar: Option<Arc<dyn Registrar>>,
    future: impl Future<Output = T>,
) -> T {
    // An inner None is not permission to inherit a different native
    // owner's registrar. Refuse rather than mask or escape an active
    // native scope. Ordinary unscoped proxy calls are unchanged.
    match registrar {
        Some(registrar) => CURRENT.scope(Some(registrar), future).await,
        None if active() => CURRENT.scope(None, future).await,
        None => future.await,
    }
}
#[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
pub(crate) fn capture_registrar() -> Option<Arc<dyn Registrar>> {
    CURRENT.try_with(Clone::clone).ok().flatten()
}

#[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
pub(crate) fn with_captured_registrar<T>(
    registrar: &Arc<dyn Registrar>,
    f: impl FnOnce() -> T,
) -> io::Result<T> {
    match CURRENT.try_with(|current| current.as_ref().is_some_and(|r| Arc::ptr_eq(r, registrar))) {
        Ok(true) => Ok(f()),
        Ok(false) => Err(io::ErrorKind::PermissionDenied.into()),
        Err(_) => Ok(CURRENT.sync_scope(Some(registrar.clone()), f)),
    }
}

pub(crate) fn active() -> bool {
    CURRENT.try_with(|_| ()).is_ok()
}
/// Native Windows carriers must reserve an exclusive local endpoint
/// before bind. A later tuple registration cannot repair shared binding.
pub(crate) fn prepare_tcp(socket: &TcpSocket) -> io::Result<()> {
    #[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
    if active() {
        return super::windows_carrier::prepare_carrier_tcp(socket);
    }
    #[cfg(not(any(
        feature = "native-ingress-lab",
        test,
        all(windows, target_arch = "x86_64", feature = "client-runtime")
    )))]
    if active() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let _ = socket;
    Ok(())
}
pub(crate) async fn bind_udp(address: SocketAddr) -> io::Result<UdpSocket> {
    #[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
    if active() {
        return super::windows_carrier::bind_carrier_udp(address);
    }
    #[cfg(not(any(
        feature = "native-ingress-lab",
        test,
        all(windows, target_arch = "x86_64", feature = "client-runtime")
    )))]
    if active() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    UdpSocket::bind(address).await
}
pub(crate) fn tcp(socket: &TcpSocket, peer: SocketAddr) -> io::Result<Lease> {
    CURRENT
        .try_with(|r| match r {
            Some(r) => r.tcp(socket, peer),
            None => Err(io::ErrorKind::PermissionDenied.into()),
        })
        .unwrap_or_else(|_| Ok(Lease::default()))
}
pub(crate) fn udp(socket: &UdpSocket, peer: SocketAddr) -> io::Result<Lease> {
    CURRENT
        .try_with(|r| match r {
            Some(r) => r.udp(socket, peer),
            None => Err(io::ErrorKind::PermissionDenied.into()),
        })
        .unwrap_or_else(|_| Ok(Lease::default()))
}

/// A listener or ordinary UDP bind is never a native carrier exclusion.
pub(crate) async fn bind_plain_udp(address: SocketAddr) -> io::Result<UdpSocket> {
    if active() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    UdpSocket::bind(address).await
}

/// Synchronous reservation for a listener transferred to a Tokio owner.
pub(crate) fn bind_std_udp_listener(address: SocketAddr) -> io::Result<std::net::UdpSocket> {
    if active() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let socket = std::net::UdpSocket::bind(address)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Bind a prepared listener without inheriting outbound carrier privileges.
pub(crate) fn listen_tcp(
    socket: TcpSocket,
    local: SocketAddr,
    backlog: u32,
) -> io::Result<TcpListener> {
    if active() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    socket.bind(local)?;
    socket.listen(backlog)
}

/// Create an unconnected TCP socket in the destination family.
pub(crate) fn new_tcp(peer: SocketAddr) -> io::Result<TcpSocket> {
    if peer.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
}

/// Admission must precede the SYN. The caller retains the returned lease
/// for the full lifetime of the connected socket.
pub(crate) fn admit_tcp_dial(socket: &TcpSocket, peer: SocketAddr) -> io::Result<Lease> {
    admit_tcp_dial_for(socket, peer, false)
}

// Only report native Windows carrier failures. Bounded by fixed stages,
// and preserve the original error without formatting endpoints.
fn native_tcp_stage<T>(bit: u32, stage: &'static str, result: io::Result<T>) -> io::Result<T> {
    #[cfg(windows)]
    if active() {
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
    }
    #[cfg(not(windows))]
    let _ = (bit, stage);
    result
}

fn admit_tcp_dial_for(socket: &TcpSocket, peer: SocketAddr, control: bool) -> io::Result<Lease> {
    if active() {
        native_tcp_stage(0, "carrier_prepare_tcp", prepare_tcp(socket))
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        let mut source = native_tcp_stage(1, "carrier_source", selected_source(peer))
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        if source.ip().is_unspecified() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        source.set_port(0);
        native_tcp_stage(2, "carrier_bind", socket.bind(source))?;
    }
    let lease = if control {
        CURRENT
            .try_with(|r| match r {
                Some(r) => r.control_tcp(socket, peer),
                None => Err(io::ErrorKind::PermissionDenied.into()),
            })
            .unwrap_or_else(|_| Ok(Lease::default()))
    } else {
        tcp(socket, peer)
    };
    native_tcp_stage(3, "carrier_register", lease)
        .map_err(|_| io::ErrorKind::PermissionDenied.into())
}

pub(crate) async fn connect_tcp(peer: SocketAddr, nodelay: bool) -> io::Result<(TcpStream, Lease)> {
    connect_tcp_for(peer, nodelay, false).await
}

/// Protected resolver/bootstrap traffic cannot inherit a user-target permit.
pub(crate) async fn connect_control_tcp(peer: SocketAddr) -> io::Result<(TcpStream, Lease)> {
    connect_tcp_for(peer, false, true).await
}

async fn connect_tcp_for(
    peer: SocketAddr,
    nodelay: bool,
    control: bool,
) -> io::Result<(TcpStream, Lease)> {
    let socket = new_tcp(peer)?;
    let lease = if control {
        admit_tcp_dial_for(&socket, peer, true)?
    } else {
        admit_tcp_dial(&socket, peer)?
    };
    let stream = native_tcp_stage(4, "carrier_os_connect", socket.connect(peer).await)?;
    if nodelay {
        stream.set_nodelay(true)?;
    }
    if stream.peer_addr()? != peer || (nodelay && !stream.nodelay()?) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok((stream, lease))
}

/// Ordinary egress without a retained native lease must never run inside
/// a native registrar. Native paths have a distinct lease-owning API.
pub(crate) async fn connect_plain_tcp(peer: SocketAddr) -> io::Result<TcpStream> {
    if active() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    connect_tcp(peer, false).await.map(|(socket, _)| socket)
}

#[derive(Debug)]
pub(crate) enum UdpDialError {
    Bind(io::Error),
    Denied,
    Connect(io::Error),
}
impl UdpDialError {
    pub(crate) fn into_io(self) -> io::Error {
        match self {
            Self::Bind(error) | Self::Connect(error) => error,
            Self::Denied => io::ErrorKind::PermissionDenied.into(),
        }
    }
}

/// Bind -> validate exact source -> register -> optionally connect.
/// QUIC can retain unconnected I/O for validated path changes outside native capture.
pub(crate) async fn dial_udp(
    local: SocketAddr,
    peer: SocketAddr,
    connected: bool,
    check_local: impl FnOnce(SocketAddr) -> bool,
) -> Result<(UdpSocket, Lease), UdpDialError> {
    let socket = bind_udp(local).await.map_err(UdpDialError::Bind)?;
    if !check_local(socket.local_addr().map_err(UdpDialError::Bind)?) {
        return Err(UdpDialError::Denied);
    }
    let mut lease = udp(&socket, peer).map_err(|_| UdpDialError::Denied)?;
    if connected {
        socket.connect(peer).await.map_err(UdpDialError::Connect)?;
        if socket.peer_addr().ok() != Some(peer) {
            return Err(UdpDialError::Denied);
        }
        if lease._resource.is_some() {
            if let Some(owner) = CURRENT.try_with(Clone::clone).ok().flatten() {
                lease.udp_owner = Some(UdpOwner {
                    registrar: Arc::downgrade(&owner),
                    local: socket.local_addr().map_err(UdpDialError::Bind)?,
                    peer,
                });
            }
        }
    }
    Ok((socket, lease))
}

/// Staged registration only: no packet is sent and no QUIC state is
/// changed. Do not expose the socket or consume the old lease before the
/// separate candidate-path validator and commit protocol are implemented.
/// Explicit authority for a request crossing the spawned transport task.
/// Weak provenance prevents an idle command from keeping an owner alive.
pub(crate) struct MigrationOwner(Weak<dyn Registrar>);

impl MigrationOwner {
    pub(crate) fn current() -> io::Result<Self> {
        let owner = CURRENT
            .try_with(Clone::clone)
            .ok()
            .flatten()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        Ok(Self(Arc::downgrade(&owner)))
    }

    pub(crate) async fn run<T>(self, future: impl Future<Output = T>) -> io::Result<T> {
        let owner = self.0.upgrade().ok_or(io::ErrorKind::PermissionDenied)?;
        if CURRENT
            .try_with(|current| current.as_ref().is_none_or(|r| !Arc::ptr_eq(r, &owner)))
            .unwrap_or(false)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(CURRENT.scope(Some(owner), future).await)
    }
}

pub(crate) struct PreparedUdp {
    socket: UdpSocket,
    lease: Lease,
}

impl Lease {
    fn scoped_udp_owner(&self, socket: &UdpSocket) -> io::Result<(&UdpOwner, Arc<dyn Registrar>)> {
        let binding = self
            .udp_owner
            .as_ref()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let owner = binding
            .registrar
            .upgrade()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        if self._resource.is_none()
            || socket.local_addr()? != binding.local
            || socket.peer_addr()? != binding.peer
            || !CURRENT
                .try_with(|current| current.as_ref().is_some_and(|r| Arc::ptr_eq(r, &owner)))
                .unwrap_or(false)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok((binding, owner))
    }

    /// The first migration phase deliberately supports same-source-address
    /// rebinding to a different port only; a different physical source is not implicitly authorized.
    pub(crate) async fn prepare_udp_replacement(
        &self,
        old_socket: &UdpSocket,
    ) -> io::Result<PreparedUdp> {
        let (old, owner) = self.scoped_udp_owner(old_socket)?;
        owner.with_udp_migration(old.local, None, old.peer, &mut || {})?;
        let mut bind = owner.source(old.peer)?;
        bind.set_port(0);
        let mut expected = old.local;
        expected.set_port(0);
        if bind != expected {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let (socket, lease) = dial_udp(bind, old.peer, true, |local| {
            let mut source = local;
            source.set_port(0);
            local != old.local && local.port() != 0 && source == expected
        })
        .await
        .map_err(UdpDialError::into_io)?;
        let candidate = PreparedUdp { socket, lease };
        candidate.recheck(self, old_socket)?;
        Ok(candidate)
    }
}

impl PreparedUdp {
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub(crate) async fn send_probe(&self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.send(bytes).await
    }

    pub(crate) async fn recv_probe(&self, bytes: &mut [u8]) -> io::Result<usize> {
        self.socket.recv(bytes).await
    }

    /// The caller has already validated the authenticated QUIC path and
    /// holds the transport close/cancellation fence. Swap both resources
    /// under the owner lock; the displaced lease is dropped by the caller
    /// after the lock is released, never from inside the callback.
    pub(crate) fn swap_verified(
        &mut self,
        old_socket: &mut UdpSocket,
        old_lease: &mut Lease,
    ) -> io::Result<()> {
        let (old, owner) = old_lease.scoped_udp_owner(old_socket)?;
        let (new, new_owner) = self.lease.scoped_udp_owner(&self.socket)?;
        if !Arc::ptr_eq(&owner, &new_owner)
            || old.peer != new.peer
            || old.local == new.local
            || old.local.ip() != new.local.ip()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let (old_local, new_local, peer) = (old.local, new.local, old.peer);
        let mut swapped = false;
        owner.with_udp_migration(old_local, Some(new_local), peer, &mut || {
            if !swapped {
                std::mem::swap(old_socket, &mut self.socket);
                std::mem::swap(old_lease, &mut self.lease);
                swapped = true;
            }
        })?;
        if !swapped {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    pub(crate) fn recheck(&self, old_lease: &Lease, old_socket: &UdpSocket) -> io::Result<()> {
        self.with_verified_pair(old_lease, old_socket, &mut || {})
    }

    /// Registrar-side read-only proof. QUIC validation is separate.
    fn with_verified_pair(
        &self,
        old_lease: &Lease,
        old_socket: &UdpSocket,
        verified: &mut dyn FnMut(),
    ) -> io::Result<()> {
        let (old, owner) = old_lease.scoped_udp_owner(old_socket)?;
        let (new, new_owner) = self.lease.scoped_udp_owner(&self.socket)?;
        if !Arc::ptr_eq(&owner, &new_owner)
            || old.peer != new.peer
            || old.local == new.local
            || old.local.ip() != new.local.ip()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        owner.with_udp_migration(old.local, Some(new.local), old.peer, verified)
    }
}

pub(crate) async fn connect_plain_udp(peer: SocketAddr) -> io::Result<UdpSocket> {
    if active() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let bind = wildcard(peer);
    dial_udp(bind, peer, true, |_| true)
        .await
        .map(|(socket, _)| socket)
        .map_err(UdpDialError::into_io)
}

fn wildcard(peer: SocketAddr) -> SocketAddr {
    if peer.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    }
}

/// Route observation selects a source without sending a datagram. On
/// Windows under native capture use the existing read-only OS query.
pub(crate) fn selected_source(peer: SocketAddr) -> io::Result<SocketAddr> {
    CURRENT
        .try_with(|r| match r {
            Some(r) => r.source(peer),
            None => Err(io::ErrorKind::PermissionDenied.into()),
        })
        .unwrap_or_else(|_| ordinary_source(peer))
}

/// Preserve the established route observation contract for existing callers.
pub(crate) fn route_source(remote: SocketAddr) -> Option<SocketAddr> {
    let mut local = selected_source(remote).ok()?;
    if local.ip().is_unspecified() {
        return None;
    }
    local.set_port(0);
    Some(local)
}

fn ordinary_source(peer: SocketAddr) -> io::Result<SocketAddr> {
    let socket = std::net::UdpSocket::bind(wildcard(peer))?;
    socket.connect(peer)?;
    socket.local_addr()
}

/// Return the same route source and its actual selected interface from
/// one read-only route observation. The capture backend independently
/// pins GUID/LUID and revalidates the network epoch.
#[cfg(target_os = "windows")]
pub(crate) fn windows_route_binding(remote: SocketAddr) -> Option<(SocketAddr, u32)> {
    windows_route_binding_inner(remote, None)
}

/// Resolve a route constrained to the interface selected by the native
/// machine owner. The owner must independently verify GUID/LUID and epoch.
#[cfg(target_os = "windows")]
#[allow(dead_code)] // Used by the explicit native physical-route owner.
pub(crate) fn windows_route_binding_on(
    remote: SocketAddr,
    interface: u32,
) -> Option<(SocketAddr, u32)> {
    if interface == 0 {
        return None;
    }
    windows_route_binding_inner(remote, Some(interface))
}

#[cfg(target_os = "windows")]
fn windows_route_binding_inner(
    remote: SocketAddr,
    selected: Option<u32>,
) -> Option<(SocketAddr, u32)> {
    use std::{
        mem,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        ptr,
    };
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{GetBestInterfaceEx, GetBestRoute2, MIB_IPFORWARD_ROW2},
        Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET},
    };
    if remote.ip().is_unspecified() || remote.ip().is_multicast() {
        return None;
    }
    let mut dst: SOCKADDR_INET = unsafe { mem::zeroed() };
    let mut source: SOCKADDR_INET = unsafe { mem::zeroed() };
    if mem::size_of::<SOCKADDR_INET>() != 28 {
        return None;
    }
    let raw = unsafe {
        std::slice::from_raw_parts_mut((&mut dst as *mut SOCKADDR_INET).cast::<u8>(), 28)
    };
    match remote {
        SocketAddr::V4(v4) => {
            raw[..2].copy_from_slice(&AF_INET.to_ne_bytes());
            raw[4..8].copy_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            if v6.scope_id() != 0 || v6.ip().to_ipv4_mapped().is_some() {
                return None;
            }
            raw[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
            raw[8..24].copy_from_slice(&v6.ip().octets());
        }
    }
    let mut interface = selected.unwrap_or(0);
    if selected.is_none()
        && unsafe { GetBestInterfaceEx((&mut dst as *mut SOCKADDR_INET).cast(), &mut interface) }
            != 0
    {
        return None;
    }
    if interface == 0 {
        return None;
    }
    let mut route: MIB_IPFORWARD_ROW2 = unsafe { mem::zeroed() };
    if unsafe {
        GetBestRoute2(
            ptr::null(),
            interface,
            ptr::null(),
            &dst,
            0,
            &mut route,
            &mut source,
        )
    } != 0
    {
        return None;
    }
    let raw =
        unsafe { std::slice::from_raw_parts((&source as *const SOCKADDR_INET).cast::<u8>(), 28) };
    let family = u16::from_ne_bytes(raw[..2].try_into().ok()?);
    let ip = match (remote, family) {
        (SocketAddr::V4(_), AF_INET) => {
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&raw[4..8]).ok()?))
        }
        (SocketAddr::V6(_), AF_INET6) if raw[24..28] == [0; 4] => {
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&raw[8..24]).ok()?))
        }
        _ => return None,
    };
    (!ip.is_unspecified() && !ip.is_multicast() && route.InterfaceIndex == interface)
        .then_some((SocketAddr::new(ip, 0), interface))
}

#[cfg(all(test, any(target_os = "linux", all(windows, target_arch = "x86_64"))))]
pub(crate) mod migration_fixture {
    use super::*;
    use std::{
        collections::HashSet,
        sync::{
            atomic::{AtomicBool, Ordering},
            Mutex,
        },
    };
    pub(crate) type Tuples = Arc<Mutex<HashSet<(SocketAddr, SocketAddr)>>>;
    struct Held {
        tuples: Tuples,
        tuple: (SocketAddr, SocketAddr),
    }
    impl Drop for Held {
        fn drop(&mut self) {
            self.tuples.lock().unwrap().remove(&self.tuple);
        }
    }
    #[derive(Default)]
    pub(crate) struct Owner {
        pub(crate) tuples: Tuples,
        retired: AtomicBool,
    }
    impl Registrar for Owner {
        fn tcp(&self, _: &TcpSocket, _: SocketAddr) -> io::Result<Lease> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
        fn udp(&self, socket: &UdpSocket, peer: SocketAddr) -> io::Result<Lease> {
            let tuple = (socket.local_addr()?, peer);
            if !tuple.0.ip().is_loopback()
                || !peer.ip().is_loopback()
                || self.retired.load(Ordering::Acquire)
                || !self.tuples.lock().unwrap().insert(tuple)
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(Lease::retain(Held {
                tuples: self.tuples.clone(),
                tuple,
            }))
        }
        fn source(&self, peer: SocketAddr) -> io::Result<SocketAddr> {
            if !peer.ip().is_loopback() || self.retired.load(Ordering::Acquire) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(SocketAddr::new(peer.ip(), 0))
        }
        fn with_udp_migration(
            &self,
            old: SocketAddr,
            candidate: Option<SocketAddr>,
            peer: SocketAddr,
            verified: &mut dyn FnMut(),
        ) -> io::Result<()> {
            let tuples = self.tuples.lock().unwrap();
            if self.retired.load(Ordering::Acquire)
                || !tuples.contains(&(old, peer))
                || candidate.is_some_and(|local| !tuples.contains(&(local, peer)))
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            verified();
            Ok(())
        }
        fn retire(&self) -> io::Result<()> {
            let _tuples = self.tuples.lock().unwrap();
            self.retired.store(true, Ordering::Release);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Refuse;
    impl Registrar for Refuse {
        fn tcp(&self, _: &TcpSocket, _: SocketAddr) -> io::Result<Lease> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
        fn udp(&self, _: &UdpSocket, _: SocketAddr) -> io::Result<Lease> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
        fn retire(&self) -> io::Result<()> {
            Ok(())
        }
    }
    #[tokio::test]
    async fn factory_rejects_plain_and_registered_egress_in_denied_scope() {
        let tcp_peer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let udp_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tcp_target = tcp_peer.local_addr().unwrap();
        let udp_target = udp_peer.local_addr().unwrap();
        scope(Some(Arc::new(Refuse)), async {
            assert!(connect_plain_tcp(tcp_target).await.is_err());
            assert!(connect_control_tcp(tcp_target).await.is_err());
            assert!(connect_plain_udp(udp_target).await.is_err());
            assert!(bind_plain_udp("127.0.0.1:0".parse().unwrap())
                .await
                .is_err());
            assert!(bind_std_udp_listener("127.0.0.1:0".parse().unwrap()).is_err());
            assert!(listen_tcp(
                new_tcp(tcp_target).unwrap(),
                "127.0.0.1:0".parse().unwrap(),
                8
            )
            .is_err());
            assert!(connect_tcp(tcp_target, true).await.is_err());
            assert!(
                dial_udp("127.0.0.1:0".parse().unwrap(), udp_target, true, |_| true)
                    .await
                    .is_err()
            );
        })
        .await;
        assert!(connect_plain_tcp(tcp_target).await.is_ok());
        assert!(connect_control_tcp(tcp_target).await.is_ok());
        assert!(connect_plain_udp(udp_target).await.is_ok());
        assert_eq!(selected_source(udp_target).unwrap().ip(), udp_target.ip());
        let reserved = bind_std_udp_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(std::net::UdpSocket::bind(reserved.local_addr().unwrap()).is_err());
        assert!(matches!(
            dial_udp("127.0.0.1:0".parse().unwrap(), udp_target, true, |_| false).await,
            Err(UdpDialError::Denied)
        ));
    }
    #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
    #[tokio::test]
    async fn staged_udp_registration_retains_both_tuples_and_rejects_wrong_owner() {
        use super::migration_fixture::Owner;

        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let peer = UdpSocket::bind(bind).await.unwrap();
            let remote = peer.local_addr().unwrap();
            let owner = Arc::new(Owner::default());
            let (socket, lease) = scope(Some(owner.clone()), async {
                dial_udp(bind.parse().unwrap(), remote, true, |_| true)
                    .await
                    .unwrap()
            })
            .await;
            let old = socket.local_addr().unwrap();
            assert!(lease.prepare_udp_replacement(&socket).await.is_err());
            scope(Some(Arc::new(Owner::default())), async {
                assert!(lease.prepare_udp_replacement(&socket).await.is_err());
            })
            .await;
            let candidate = scope(Some(owner.clone()), async {
                lease.prepare_udp_replacement(&socket).await.unwrap()
            })
            .await;
            let next = candidate.socket.local_addr().unwrap();
            assert_ne!(old, next);
            assert_eq!(candidate.socket.peer_addr().unwrap(), remote);
            assert_eq!(owner.tuples.lock().unwrap().len(), 2);
            let mut probe = [0u8; 1];
            assert!(tokio::time::timeout(
                std::time::Duration::from_millis(25),
                peer.recv_from(&mut probe),
            )
            .await
            .is_err());
            scope(Some(owner.clone()), async {
                candidate.recheck(&lease, &socket).unwrap();
                let mut commits = 0;
                candidate
                    .with_verified_pair(&lease, &socket, &mut || commits += 1)
                    .unwrap();
                assert_eq!(commits, 1);
                owner.retire().unwrap();
                assert!(candidate.recheck(&lease, &socket).is_err());
                assert!(candidate
                    .with_verified_pair(&lease, &socket, &mut || commits += 1)
                    .is_err());
                assert_eq!(commits, 1);
                assert!(lease.prepare_udp_replacement(&socket).await.is_err());
            })
            .await;
            drop(candidate);
            assert_eq!(owner.tuples.lock().unwrap().len(), 1);
            assert_eq!(socket.local_addr().unwrap(), old);
            drop(lease);
            assert!(owner.tuples.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn scoped_denial_never_leaks_to_other_tasks() {
        let socket = TcpSocket::new_v4().unwrap();
        let peer = "127.0.0.1:443".parse().unwrap();
        assert!(tcp(&socket, peer).is_ok());
        scope(Some(Arc::new(Refuse)), async {
            assert!(active());
            assert!(tcp(&socket, peer).is_err());
            scope(None, async {
                assert!(active());
                assert!(tcp(&socket, peer).is_err());
                let udp_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                assert!(udp(&udp_socket, peer).is_err());
                scope(None, async {
                    assert!(tcp(&socket, peer).is_err());
                })
                .await;
            })
            .await;
            assert!(tcp(&socket, peer).is_err());
            assert!(!tokio::spawn(async { active() }).await.unwrap());
        })
        .await;
        assert!(!active());
        assert!(tcp(&socket, peer).is_ok());
    }
}
