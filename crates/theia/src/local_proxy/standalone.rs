//! Standalone local egress, sharing the SmartTheia negotiation and WinINet
//! owner. Modify uses the shared engine; runtime failures are fail-closed.
use super::{
    ingress::{self, HttpOnce, Request},
    LOCAL_LIMIT, REPLY_TIMEOUT,
};
use crate::{
    anti_dpi::{
        authority::{Active, Candidate},
        diagnostic::RunContext,
        dns,
        session::{Command, Control, DiagnosticUpdate, Job, Phase},
        Decision,
    },
    client::ClientError,
    net::guarded_io::{revoked, GuardedIo},
    network_scope,
    protocol::{Address, ErrorCode},
    routing::{
        self, carrier_socket,
        dpi::{self, Engine, UdpStrategy},
        flow::{FlowCancellation, FlowLease, FlowTable, Protocol},
        packet::{FlowKey, Transport},
        policy_lease::{PolicyLease, PolicyState},
        PacketAction,
    },
    udp_relay,
};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, RwLock,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, Semaphore},
    task::JoinSet,
    time::{timeout, Instant},
};

#[cfg(target_arch = "x86_64")]
#[path = "standalone/tun_actor.rs"]
#[allow(dead_code)] // Machine owner supplies the concrete protected OS scope.
mod tun_actor;
#[cfg(target_arch = "x86_64")]
#[path = "standalone/tun_diagnostic.rs"]
mod tun_diagnostic;

fn denied() -> ClientError {
    ClientError::Open(ErrorCode::PolicyDenied)
}

struct Runtime {
    active: RwLock<Arc<Active>>,
    epoch: u64,
    roots: crate::pki::TrustRoots,
    resolver_slots: crate::net::probe::PriorityBudget,
    flows: Arc<FlowTable>,
    // TUN evidence is never read from the System Proxy cache.
    tun_evidence: dpi::StandaloneEvidence,
    native_tun: bool,
    native_guard: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    // Aggregate successful native Pass carrier receives, not delivery proof.
    native_udp_pass_rx: AtomicU64,
    control: Arc<Control>,
}

impl Runtime {
    fn live(&self) -> bool {
        if network_scope::generation() != Some(self.epoch) {
            if self.native_tun {
                crate::diag!(
                    Error,
                    "tun_runtime",
                    "stage_failed",
                    "stage" = crate::diagnostics::Value::Label("network_epoch")
                );
                crate::network_scope::report_notification_counts("network_epoch_changed");
            }
            self.revoke();
            return false;
        }
        if self.native_tun && !self.native_guard.as_ref().is_some_and(|guard| guard()) {
            crate::diag!(
                Error,
                "tun_runtime",
                "stage_failed",
                "stage" = crate::diagnostics::Value::Label("guard_continuity")
            );
            self.revoke();
            return false;
        }
        self.control.ready()
    }

    fn snapshot(&self) -> Result<Arc<Active>, ClientError> {
        self.active
            .read()
            .map(|active| active.clone())
            .map_err(|_| denied())
    }

    fn revoke(&self) {
        if let Ok(active) = self.snapshot() {
            active.revoke();
        }
    }

    fn publication_status(&self) {
        if let Ok(active) = self.snapshot() {
            self.control.publication(
                active.policy().revision(),
                active.policy().digest(),
                self.live() && active.live() && active.document().anti_dpi.consent.direct_egress,
            );
        }
    }

    fn apply(&self, candidate: Candidate, expected: [u8; 32]) -> Result<(), String> {
        let old = self.snapshot().map_err(|error| error.to_string())?;
        if !self.live()
            || !old.matches_path(candidate.path())
            || old.document().anti_dpi.id != candidate.document().anti_dpi.id
            || old.document().anti_dpi.ingress_mode != candidate.document().anti_dpi.ingress_mode
            || old.document().anti_dpi.proxy != candidate.document().anti_dpi.proxy
        {
            return Err("Wrong owner/configuration or listener changes require Disconnect".into());
        }
        // The disk floor is the durable CAS authority. Old flows must never
        // survive a publication; a failed/uncertain activation is fail closed.
        candidate
            .apply_over(expected, &old)
            .map_err(|error| error.to_string())?;
        old.revoke();
        let next = candidate.activate().map_err(|error| error.to_string())?;
        *self
            .active
            .write()
            .map_err(|_| "publication lock poisoned".to_owned())? = Arc::new(next);
        self.publication_status();
        Ok(())
    }

    fn begin_flow(
        &self,
        pin: PolicyLease,
        protocol: Protocol,
        address: Address,
        port: u16,
        action: PacketAction,
        native: Option<FlowKey>,
    ) -> Result<FlowLease, ClientError> {
        if self.native_tun != native.is_some() || !self.live() {
            return Err(denied());
        }
        if let Some(key) = native {
            if key.destination.port() != port
                || !matches!(
                    (protocol, key.transport),
                    (Protocol::Tcp, Transport::Tcp) | (Protocol::Udp, Transport::Udp)
                )
            {
                return Err(denied());
            }
            return self
                .flows
                .begin_native_target_pinned(pin, key, address, action);
        }
        self.flows
            .begin_pinned(pin, protocol, address, port, action)
    }

    async fn resolve_pins(
        &self,
        active: &Arc<Active>,
        name: &str,
        diagnostic: bool,
        cancellation: Option<&FlowCancellation>,
    ) -> Result<dns::Pins, dns::DnsError> {
        let live = || {
            self.live()
                && active.live()
                && cancellation.is_none_or(FlowCancellation::live)
                && active.document().anti_dpi.consent.direct_egress
        };
        let _permit = tokio::select! {
            biased;
            _ = revoked(&live) => return Err(dns::DnsError::Cancelled),
            result = async {
                if diagnostic {
                    self.resolver_slots.diagnostic(Instant::now() + Duration::from_secs(6))
                        .await.ok_or(dns::DnsError::Limit)
                } else {
                    timeout(Duration::from_secs(6), self.resolver_slots.production(1))
                        .await.map_err(|_| dns::DnsError::Timeout)?
                        .map_err(|_| dns::DnsError::Limit)
                }
            } => result?,
        };
        dns::resolve(
            active.document().anti_dpi.resolver.as_ref(),
            active.policy(),
            name,
            &self.roots,
            &live,
            Instant::now() + Duration::from_secs(6),
        )
        .await
    }

    async fn target(
        &self,
        active: &Arc<Active>,
        address: &Address,
        port: u16,
        allow_modify: bool,
        family_v4: Option<bool>,
        cancellation: Option<&FlowCancellation>,
    ) -> Result<Target, ClientError> {
        self.target_for(
            active,
            address,
            port,
            allow_modify,
            family_v4,
            false,
            cancellation,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn target_for(
        &self,
        active: &Arc<Active>,
        address: &Address,
        port: u16,
        allow_modify: bool,
        family_v4: Option<bool>,
        diagnostic: bool,
        cancellation: Option<&FlowCancellation>,
    ) -> Result<Target, ClientError> {
        if self.native_tun != cancellation.is_some()
            || cancellation.is_some_and(|life| !life.live())
            || !self.live()
            || !active.live()
            || !active.document().anti_dpi.consent.direct_egress
            || port == 0
        {
            return Err(denied());
        }
        let policy = active.policy();
        let allow_modify = allow_modify && active.document().anti_dpi.consent.direct_dpi;
        let pins = match address {
            Address::Dns(name) => {
                let name = routing::domain_name(name).map_err(|_| ClientError::Protocol)?;
                // Reject conclusive Drop or inapplicable Modify before DNS.
                match policy.classify_domain(&name) {
                    Decision::Drop => return Err(denied()),
                    Decision::Modify if !allow_modify => return Err(denied()),
                    _ => {}
                }
                let result = self
                    .resolve_pins(active, &name, diagnostic, cancellation)
                    .await
                    .map_err(|error| match error {
                        dns::DnsError::PolicyDenied | dns::DnsError::Cancelled => denied(),
                        dns::DnsError::Tls => ClientError::Tls,
                        dns::DnsError::Timeout => ClientError::Timeout,
                        dns::DnsError::Limit => ClientError::Open(ErrorCode::ResourceLimit),
                        _ => ClientError::Open(ErrorCode::DialFailed),
                    })?;
                if !(result.decision() == Decision::Pass
                    || (allow_modify && result.decision() == Decision::Modify))
                    || !result.current()
                {
                    return Err(denied());
                }
                Some(result)
            }
            Address::V4(_) | Address::V6(_) => None,
        };
        let ip = match (address, &pins) {
            (_, Some(pins)) => *pins
                .addresses()
                .iter()
                .find(|ip| family_v4.is_none_or(|v4| ip.is_ipv4() == v4))
                .ok_or_else(denied)?,
            (Address::V4(bytes), None) => IpAddr::from(*bytes),
            (Address::V6(bytes), None) => IpAddr::from(*bytes),
            _ => return Err(denied()),
        };
        let ip = crate::anti_dpi::canonical_ip(ip);
        if pins.is_none() && policy.classify_literal(ip) != Decision::Pass {
            return Err(denied());
        }
        let peer = SocketAddr::new(ip, port);
        let scope = network_scope::observe(peer).ok_or_else(denied)?;
        let decision = pins.as_ref().map_or(Decision::Pass, dns::Pins::decision);
        let target = Target {
            peer,
            scope,
            pins,
            decision,
            active: active.clone(),
            cancellation: cancellation.cloned(),
            #[cfg(target_arch = "x86_64")]
            diagnostic: None,
        };
        if !target.live(self) {
            return Err(denied());
        }
        Ok(target)
    }
}

struct Target {
    peer: SocketAddr,
    scope: network_scope::Scope,
    pins: Option<dns::Pins>,
    decision: Decision,
    active: Arc<Active>,
    cancellation: Option<FlowCancellation>,
    #[cfg(target_arch = "x86_64")]
    diagnostic: Option<Arc<tun_diagnostic::Reservation>>,
}

impl Target {
    fn diagnostic_live(&self) -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            self.diagnostic.as_ref().is_none_or(|lease| lease.live())
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            true
        }
    }
    fn live(&self, runtime: &Runtime) -> bool {
        runtime.live()
            && self.active.live()
            && self
                .cancellation
                .as_ref()
                .is_none_or(FlowCancellation::live)
            && self.pins.as_ref().is_none_or(dns::Pins::current)
            && network_scope::observe(self.peer) == Some(self.scope)
            && self.diagnostic_live()
    }
}

async fn tcp(
    runtime: &Runtime,
    target: &Target,
) -> Result<(TcpStream, carrier_socket::Lease), ClientError> {
    {
        let live = || target.live(runtime);
        let (origin, admission) = tokio::select! {
            biased;
            _ = revoked(&live) => return Err(denied()),
            result = timeout(Duration::from_secs(6), carrier_socket::connect_tcp(target.peer, false)) =>
                result.map_err(|_| ClientError::Timeout)?
                    .map_err(|e| if e.kind() == std::io::ErrorKind::PermissionDenied {
                        denied()
                    } else { ClientError::Open(ErrorCode::DialFailed) })?,
        };
        if !target.live(runtime)
            || !origin
                .local_addr()
                .is_ok_and(|a| target.scope.matches_local(a))
        {
            return Err(denied());
        }
        Ok((origin, admission))
    }
}

fn pass_pin(runtime: &Arc<Runtime>, target: &Arc<Target>) -> Result<PolicyLease, ClientError> {
    let digest = target.active.policy().digest();
    let runtime = runtime.clone();
    let target = target.clone();
    let authority = PolicyState::standalone(
        digest,
        Arc::new(move || {
            target.live(&runtime) && target.active.document().anti_dpi.consent.direct_egress
        }),
        false,
    );
    authority.set_enabled(false);
    authority.pin(digest)
}

fn modify_engine(
    runtime: &Arc<Runtime>,
    target: &Arc<Target>,
    native: bool,
) -> Result<(Arc<Engine>, PolicyLease), ClientError> {
    let digest = target.active.policy().digest();
    let stun = target.active.document().anti_dpi.consent.direct_dpi_stun;
    if native != runtime.native_tun {
        return Err(denied());
    }
    let evidence = if native {
        &runtime.tun_evidence
    } else {
        &target.active.evidence
    };
    let runtime = runtime.clone();
    let target = target.clone();
    let authority = PolicyState::standalone(
        digest,
        Arc::new(move || {
            target.live(&runtime) && target.active.document().anti_dpi.consent.direct_dpi
        }),
        stun,
    );
    let pin = authority.pin(digest)?;
    let engine = if native {
        Engine::new_standalone_tun(authority, evidence)
    } else {
        Engine::new_standalone(authority, evidence)
    };
    Ok((Arc::new(engine), pin))
}

async fn open_modify_tcp(
    runtime: &Arc<Runtime>,
    target: &Arc<Target>,
    address: &Address,
    port: u16,
    native: Option<FlowKey>,
) -> Result<(dpi::Tunnel, FlowLease), ClientError> {
    let Address::Dns(name) = address else {
        return Err(denied());
    };
    let (engine, pin) = modify_engine(runtime, target, native.is_some())?;
    let flow = runtime.begin_flow(
        pin.clone(),
        Protocol::Tcp,
        address.clone(),
        port,
        PacketAction::Modify,
        native,
    )?;
    let tunnel = flow
        .guard(async {
            let _permit = timeout(Duration::from_secs(6), runtime.resolver_slots.production(2))
                .await
                .map_err(|_| ClientError::Timeout)?
                .map_err(|_| denied())?;
            engine
                .open_checked_pinned(name, port, &[target.peer.ip()], &pin)
                .await?
                .ok_or_else(denied)
        })
        .await?;
    flow.check_pending()?;
    runtime
        .control
        .note_tcp_prepared(tunnel.prepared_strategy());
    Ok((tunnel, flow))
}

async fn modify_tcp(
    runtime: Arc<Runtime>,
    target: Arc<Target>,
    mut socket: TcpStream,
    is_http: bool,
    address: Address,
    port: u16,
) -> Result<(), ClientError> {
    let live = || target.live(&runtime);
    let opened = open_modify_tcp(&runtime, &target, &address, port, None);
    let (tunnel, flow) = match tokio::select! {
        biased;
        _ = revoked(&live) => Err(denied()),
        result = opened => result,
    } {
        Ok(value) => value,
        Err(error) => {
            ingress::failure(&mut socket, is_http, &error).await;
            return Err(error);
        }
    };
    tokio::select! {
        biased;
        _ = revoked(&live) => return Err(denied()),
        result = ingress::success(&mut socket, is_http) => result?,
    }
    tokio::select! {
        biased;
        _ = revoked(&live) => Err(denied()),
        result = flow.guard(tunnel.relay_local(socket, &flow)) => result,
    }
}

// Resolve a native tuple into an owned logical target before starting an
// asynchronous relay. The ledger actor is not borrowed during network IO.
#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
struct NativeTarget {
    key: FlowKey,
    incarnation: u64,
    address: Address,
    cancellation: FlowCancellation,
    diagnostic: Option<Arc<tun_diagnostic::Reservation>>,
}
#[cfg(target_arch = "x86_64")]
impl NativeTarget {
    #[allow(dead_code)]
    fn resolve(
        store: &mut routing::tun_ledger::store::Store,
        key: FlowKey,
        incarnation: u64,
        cancellation: FlowCancellation,
    ) -> Result<Self, ClientError> {
        if !cancellation.live()
            || incarnation == 0
            || key.interface == 0
            || key.source.port() == 0
            || key.destination.port() == 0
            || key.source.is_ipv4() != key.destination.is_ipv4()
            || [key.source.ip(), key.destination.ip()]
                .iter()
                .any(|ip| matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()))
        {
            return Err(denied());
        }
        let address = match store.target(key.destination.ip()).map_err(|_| denied())? {
            routing::tun_ledger::Target::Mapped(name) => Address::Dns(name.to_owned()),
            routing::tun_ledger::Target::Literal(IpAddr::V4(ip)) => Address::V4(ip.octets()),
            routing::tun_ledger::Target::Literal(IpAddr::V6(ip)) => Address::V6(ip.octets()),
            routing::tun_ledger::Target::Unassigned => return Err(denied()),
        };
        Ok(Self {
            key,
            incarnation,
            address,
            cancellation,
            diagnostic: None,
        })
    }
}

// Verify the actual L3 frame at the ring boundary, not the tuple claimed
// by an asynchronous staging callback. No synthetic target is used to
// authorize physical egress. The identity belongs to this adapter actor.
#[cfg(target_arch = "x86_64")]
fn native_reply_meta(
    key: FlowKey,
    frame: &[u8],
) -> Result<routing::packet::PacketMeta, ClientError> {
    if frame.len() > 1500 || key.interface == 0 {
        return Err(denied());
    }
    let meta = routing::packet::PacketMeta::parse(frame, key.interface).map_err(|_| denied())?;
    if meta.flow.source != key.destination
        || meta.flow.destination != key.source
        || meta.flow.transport != key.transport
    {
        return Err(denied());
    }
    Ok(meta)
}

#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
struct NativeTcpPermit {
    registrar: Arc<dyn carrier_socket::Registrar>,
    key: FlowKey,
    incarnation: u64,
    runtime: Arc<Runtime>,
    target: Arc<Target>,
    flow: Arc<FlowLease>,
    action: PacketAction,
    modify: Option<dpi::FallbackPolicy>,
    live: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
impl NativeTcpPermit {
    // The owner retains this permit until the adapter has drained or
    // revoked the incarnation. It may release local TCP control before
    // commitment, but never peer data before the shared relay commits.
    fn admit(&self, key: FlowKey, incarnation: u64) -> Result<(), ClientError> {
        if key != self.key || incarnation != self.incarnation || incarnation == 0 {
            return Err(denied());
        }
        carrier_socket::with_captured_registrar(&self.registrar, || self.check(false))
            .unwrap_or_else(|_| Err(denied()))
    }

    fn check(&self, payload: bool) -> Result<(), ClientError> {
        if !self.live.load(Ordering::Acquire)
            || !self.target.live(&self.runtime)
            || self.modify.as_ref().is_some_and(|p| p.check().is_err())
        {
            return Err(denied());
        }
        self.flow.check_native_io(
            self.key,
            self.target.active.policy().digest(),
            self.action,
            payload,
        )
    }

    fn deliver(
        &self,
        key: FlowKey,
        incarnation: u64,
        frame: &[u8],
        inject: impl FnOnce(&[u8]) -> Result<(), ClientError>,
    ) -> Result<(), ClientError> {
        if key != self.key || incarnation != self.incarnation || incarnation == 0 {
            return Err(denied());
        }
        let meta = native_reply_meta(key, frame)?;
        carrier_socket::with_captured_registrar(&self.registrar, || {
            self.check(meta.payload_len != 0)?;
            inject(frame)
        })
        .unwrap_or_else(|_| Err(denied()))
    }

    fn retire(&self) {
        self.live.store(false, Ordering::Release);
        self.flow.retire();
    }
}

#[cfg(target_arch = "x86_64")]
struct NativeTcpLife {
    live: Arc<std::sync::atomic::AtomicBool>,
    drained: bool,
}
#[cfg(target_arch = "x86_64")]
impl Drop for NativeTcpLife {
    fn drop(&mut self) {
        // Cancellation/error is not permission to drain stale bytes. A
        // normal completion leaves the exact permit with the ring owner
        // for its bounded final drain, then explicit retirement.
        if !self.drained {
            self.live.store(false, Ordering::Release);
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[allow(clippy::too_many_arguments)]
fn publish_tcp_permit(
    ready: tokio::sync::oneshot::Sender<NativeTcpPermit>,
    runtime: &Arc<Runtime>,
    target: &Arc<Target>,
    flow: &Arc<FlowLease>,
    key: FlowKey,
    incarnation: u64,
    action: PacketAction,
    modify: Option<dpi::FallbackPolicy>,
) -> Result<NativeTcpLife, ClientError> {
    let live = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let permit = NativeTcpPermit {
        registrar: carrier_socket::capture_registrar().ok_or_else(denied)?,
        key,
        incarnation,
        runtime: runtime.clone(),
        target: target.clone(),
        flow: flow.clone(),
        action,
        modify,
        live: live.clone(),
    };
    permit.admit(key, incarnation)?;
    ready.send(permit).map_err(|_| denied())?;
    Ok(NativeTcpLife {
        live,
        drained: false,
    })
}

async fn copy_scoped_tcp(
    local: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    origin: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
) -> Result<(), ClientError> {
    tokio::io::copy_bidirectional(local, origin)
        .await
        .map(|_| ())
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::PermissionDenied {
                denied()
            } else {
                ClientError::Io
            }
        })
}

// Proxy CONNECT, absolute-form HTTP and native TUN share exactly the
// same Pass commitment, bidirectional I/O checks and payload counters.
// The ingress adapter still owns its response/receipt and outer deadline.
async fn copy_pass_tcp<L: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    local: L,
    origin: TcpStream,
    runtime: &Runtime,
    flow: &FlowLease,
    live: &(dyn Fn() -> bool + Sync),
) -> Result<(), ClientError> {
    copy_pass_tcp_counted(
        local,
        origin,
        flow,
        live,
        &runtime.control.uploaded,
        &runtime.control.downloaded,
    )
    .await
}

// Share the actual guarded relay with the native socket regression.
// Test fixtures supply isolated loopback sockets and an independent
// authority; production still supplies its real runtime/flow checks.
async fn copy_pass_tcp_counted<L: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    local: L,
    origin: TcpStream,
    flow: &FlowLease,
    live: &(dyn Fn() -> bool + Sync),
    uploaded: &AtomicU64,
    downloaded: &AtomicU64,
) -> Result<(), ClientError> {
    let mut local = GuardedIo::new(local, live)
        .with_flow(flow, PacketAction::Pass)
        .counted(downloaded);
    let mut origin = GuardedIo::new(origin, live)
        .with_flow(flow, PacketAction::Pass)
        .counted(uploaded);
    copy_scoped_tcp(&mut local, &mut origin).await
}

#[cfg(target_arch = "x86_64")]
async fn copy_native_tcp(
    local: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    origin: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    live: &(dyn Fn() -> bool + Sync),
) -> Result<(), ClientError> {
    tokio::select! {
        biased;
        _ = revoked(live) => Err(denied()),
        result = timeout(Duration::from_secs(60), copy_scoped_tcp(local, origin)) =>
            result.map_err(|_| ClientError::Timeout)?,
    }
}

// Once per fixed stage per process, so hostile traffic cannot amplify
// failure traces. Return the original typed error; never authorize retry.
#[cfg(target_arch = "x86_64")]
fn tun_tcp_failure(bit: u32, stage: &'static str, error: ClientError) -> ClientError {
    use std::sync::atomic::AtomicU32;
    static SEEN: AtomicU32 = AtomicU32::new(0);
    let flag = 1u32 << bit;
    if SEEN.fetch_or(flag, Ordering::Relaxed) & flag == 0 {
        crate::diag!(
            Error,
            "tun_runtime",
            "stage_failed",
            "stage" = crate::diagnostics::Value::Label(stage),
            "category" = crate::diagnostics::Value::Label(crate::client::error_kind(&error))
        );
    }
    error
}

// The TUN driver owns the bounded application stream/packet buffers. It
// supplies the accepted native tuple, not a guessed SNI or a proxy hop.
// The native owner must supply the actual isolated ring and scoped registrar.
#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
async fn relay_tun_tcp<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    runtime: Arc<Runtime>,
    target: NativeTarget,
    stream: T,
    ready: tokio::sync::oneshot::Sender<NativeTcpPermit>,
) -> Result<(), ClientError> {
    if target.diagnostic.is_some() {
        return tun_diagnostic::relay_tcp(runtime, target, stream, ready).await;
    }
    let NativeTarget {
        key,
        incarnation,
        address,
        cancellation,
        diagnostic: _,
    } = target;
    if key.transport != Transport::Tcp || !runtime.native_tun || !carrier_socket::active() {
        return Err(denied());
    }
    let active = runtime.snapshot()?;
    let port = key.destination.port();
    let allow_modify = matches!(port, 443 | 8443);
    let target = Arc::new(
        runtime
            .target(
                &active,
                &address,
                port,
                allow_modify,
                Some(key.destination.is_ipv4()),
                Some(&cancellation),
            )
            .await
            .map_err(|error| tun_tcp_failure(0, "tcp_target", error))?,
    );
    let live = || target.live(&runtime);
    match target.decision {
        Decision::Modify => {
            let (tunnel, flow) = tokio::select! {
                biased;
                _ = revoked(&live) => return Err(denied()),
                result = open_modify_tcp(&runtime, &target, &address, port, Some(key)) => result?,
            };
            let flow = Arc::new(flow);
            let mut life = publish_tcp_permit(
                ready,
                &runtime,
                &target,
                &flow,
                key,
                incarnation,
                PacketAction::Modify,
                Some(tunnel.fallback_policy()),
            )?;
            let result = tokio::select! {
                biased;
                _ = revoked(&live) => Err(denied()),
                result = flow.guard(tunnel.relay_local(stream, &flow)) => result,
            };
            life.drained = result.is_ok();
            result
        }
        Decision::Pass => {
            let pin = pass_pin(&runtime, &target)
                .map_err(|error| tun_tcp_failure(1, "tcp_policy_pin", error))?;
            let flow = runtime
                .begin_flow(
                    pin,
                    Protocol::Tcp,
                    address,
                    port,
                    PacketAction::Pass,
                    Some(key),
                )
                .map_err(|error| tun_tcp_failure(2, "tcp_flow_reservation", error))?;
            let (origin, _admission) = tcp(&runtime, &target)
                .await
                .map_err(|error| tun_tcp_failure(3, "tcp_carrier_connect", error))?;
            let flow = Arc::new(flow);
            let mut life = publish_tcp_permit(
                ready,
                &runtime,
                &target,
                &flow,
                key,
                incarnation,
                PacketAction::Pass,
                None,
            )
            .map_err(|error| tun_tcp_failure(4, "tcp_permit_publish", error))?;
            let result = flow
                .guard(async {
                    tokio::select! {
                        biased;
                        _ = revoked(&live) => Err(denied()),
                        result = timeout(Duration::from_secs(60),
                            copy_pass_tcp(stream, origin, &runtime, &flow, &live)) =>
                            result.map_err(|_| ClientError::Timeout)?,
                    }
                })
                .await;
            life.drained = result.is_ok();
            result.map_err(|error| tun_tcp_failure(5, "tcp_relay", error))
        }
        _ => Err(denied()),
    }
}

#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
struct PreparedVirtualDns {
    runtime: Arc<Runtime>,
    registrar: Arc<dyn carrier_socket::Registrar>,
    key: FlowKey,
    incarnation: u64,
    bytes: Vec<u8>,
    tcp: bool,
    active: Arc<Active>,
    verdict: routing::tun_ledger::dns::Verdict,
    pins: Option<dns::Pins>,
    cancellation: FlowCancellation,
    diagnostic: Option<Arc<tun_diagnostic::Reservation>>,
}

#[cfg(target_arch = "x86_64")]
impl PreparedVirtualDns {
    fn live(&self) -> bool {
        self.runtime.native_tun
            && self.cancellation.live()
            && self.runtime.live()
            && self.active.live()
            && self
                .runtime
                .snapshot()
                .is_ok_and(|current| Arc::ptr_eq(&current, &self.active))
            && self.active.document().anti_dpi.consent.direct_egress
            && self.pins.as_ref().is_none_or(dns::Pins::current)
            && self.diagnostic.as_ref().is_none_or(|lease| lease.live())
    }

    #[allow(dead_code)]
    fn publish(self, store: &mut routing::tun_ledger::store::Store) -> Option<NativeDnsReply> {
        use routing::tun_ledger::dns::{self as wire, Verdict};
        let reply = carrier_socket::with_captured_registrar(&self.registrar, || {
            let verify = |_: &str, _: routing::tun_ledger::Family| {
                if matches!(self.verdict, Verdict::Verified | Verdict::NoAddress)
                    && !self.pins.as_ref().is_some_and(dns::Pins::current)
                {
                    Verdict::Unavailable
                } else {
                    self.verdict
                }
            };
            let live = || self.live();
            let reply = if self.tcp {
                wire::answer_tcp(&self.bytes, store, verify, live)
            } else {
                wire::answer(&self.bytes, store, verify, live)
            };
            // Allocation is durable before publication. Revocation after
            // that write never reclaims a possibly advertised alias.
            reply.filter(|_| self.live())
        })
        .ok()
        .flatten()?;
        Some(NativeDnsReply {
            prepared: self,
            answer: reply,
        })
    }
}

/// The virtual DNS answer carries the protected resolver, current policy,
/// exact native incarnation and publication evidence to the output actor.
/// No raw Vec is returned from durable allocation without this fence.
#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
struct NativeDnsReply {
    prepared: PreparedVirtualDns,
    answer: Vec<u8>,
}
#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
impl NativeDnsReply {
    fn check(&self, key: FlowKey, incarnation: u64) -> Result<(), ClientError> {
        if key != self.prepared.key
            || incarnation != self.prepared.incarnation
            || incarnation == 0
            || !self.prepared.live()
        {
            return Err(denied());
        }
        Ok(())
    }

    fn stage(
        &self,
        key: FlowKey,
        incarnation: u64,
        stage: impl FnOnce(&[u8]) -> Result<(), ClientError>,
    ) -> Result<(), ClientError> {
        carrier_socket::with_captured_registrar(&self.prepared.registrar, || {
            self.check(key, incarnation)?;
            stage(&self.answer)
        })
        .unwrap_or_else(|_| Err(denied()))
    }

    /// The actor must retain one reply at a time for a TCP DNS flow, until
    /// its serialized segments are drained, including any retransmissions.
    /// UDP carries the entire reply. TCP may carry a slice of this exact
    /// framed response; sequence/window processing remains in the stack.
    fn deliver(
        &self,
        key: FlowKey,
        incarnation: u64,
        frame: &[u8],
        inject: impl FnOnce(&[u8]) -> Result<(), ClientError>,
    ) -> Result<(), ClientError> {
        carrier_socket::with_captured_registrar(&self.prepared.registrar, || {
            self.check(key, incarnation)?;
            let meta = native_reply_meta(key, frame)?;
            let payload = &frame[frame.len() - meta.payload_len..];
            let matches = match key.transport {
                Transport::Udp => payload == self.answer.as_slice(),
                Transport::Tcp => {
                    payload.is_empty() || self.answer.windows(payload.len()).any(|p| p == payload)
                }
            };
            if !matches {
                return Err(denied());
            }
            inject(frame)
        })
        .unwrap_or_else(|_| Err(denied()))
    }
}

#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
async fn prepare_virtual_dns(
    runtime: Arc<Runtime>,
    key: FlowKey,
    incarnation: u64,
    resolver: IpAddr,
    bytes: Vec<u8>,
    cancellation: FlowCancellation,
    diagnostic: Option<Arc<tun_diagnostic::Reservation>>,
) -> Result<PreparedVirtualDns, ClientError> {
    use routing::tun_ledger::{
        dns::{self as wire, Verdict},
        Family,
    };
    if !cancellation.live()
        || !runtime.native_tun
        || !carrier_socket::active()
        || bytes.len() > 4098
        || incarnation == 0
        || key.interface == 0
        || key.source.port() == 0
        || key.destination.port() != 53
        || key.destination.ip() != resolver
        || key.source.is_ipv4() != key.destination.is_ipv4()
        || [key.source.ip(), key.destination.ip()]
            .iter()
            .any(|ip| matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()))
    {
        return Err(denied());
    }
    let tcp = key.transport == Transport::Tcp;
    let active = runtime.snapshot()?;
    if !runtime.live() || !active.live() || !active.document().anti_dpi.consent.direct_egress {
        return Err(denied());
    }
    let mut result = PreparedVirtualDns {
        runtime: runtime.clone(),
        registrar: carrier_socket::capture_registrar().ok_or_else(denied)?,
        key,
        incarnation,
        bytes,
        tcp,
        active,
        verdict: Verdict::Unavailable,
        pins: None,
        cancellation,
        diagnostic,
    };
    let query = if tcp {
        let Some(length) = result.bytes.get(..2) else {
            return Ok(result);
        };
        let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
        if length + 2 != result.bytes.len() {
            return Ok(result);
        }
        &result.bytes[2..]
    } else {
        &result.bytes[..]
    };
    let Some((name, family)) = wire::resolution_question(query) else {
        return Ok(result); // FORMERR/NOTIMP produced without any network operation.
    };
    if result
        .diagnostic
        .as_ref()
        .is_some_and(|lease| !lease.dns_name(&name))
    {
        return Err(denied());
    }
    if result.active.policy().classify_domain(&name) == Decision::Drop {
        result.verdict = Verdict::Refused;
        return Ok(result);
    }
    let pins = {
        let live = || result.live();
        tokio::select! {
            biased;
            _ = revoked(&live) => return Err(denied()),
            pins = runtime.resolve_pins(&result.active, &name, result.diagnostic.is_some(), Some(&result.cancellation)) => pins,
        }
    };
    match pins {
        Ok(pins) => {
            let consent = &result.active.document().anti_dpi.consent;
            let permitted = pins.decision() == Decision::Pass
                || (pins.decision() == Decision::Modify && consent.direct_dpi);
            if !permitted {
                result.verdict = Verdict::Refused;
            } else if pins.current() {
                result.verdict = if pins
                    .addresses()
                    .iter()
                    .any(|ip| ip.is_ipv4() == (family == Family::V4))
                {
                    Verdict::Verified
                } else {
                    Verdict::NoAddress
                };
                result.pins = Some(pins);
            }
        }
        Err(dns::DnsError::PolicyDenied) => result.verdict = Verdict::Refused,
        Err(_) => {}
    }
    Ok(result)
}

async fn handle(
    runtime: Arc<Runtime>,
    mut socket: TcpStream,
    is_http: bool,
) -> Result<(), ClientError> {
    let active = runtime.snapshot()?;
    let live = || runtime.live() && active.live();
    if !live() {
        return Err(denied());
    }
    let request = tokio::select! {
        biased;
        _ = revoked(&live) => return Err(denied()),
        result = ingress::negotiate(&mut socket, is_http) => result?,
    };
    let (address, port, plain) = match request {
        Request::Tcp {
            address,
            port,
            plain,
        } => (address, port, plain),
        Request::Udp { address, port } => {
            return association(runtime.clone(), active.clone(), socket, address, port).await
        }
    };
    let allow_modify = plain.is_none() && matches!(port, 443 | 8443);
    let target = match runtime
        .target(&active, &address, port, allow_modify, None, None)
        .await
    {
        Ok(target) => target,
        Err(error) => {
            ingress::failure(&mut socket, is_http, &error).await;
            return Err(error);
        }
    };
    if target.decision == Decision::Modify {
        return modify_tcp(
            runtime.clone(),
            Arc::new(target),
            socket,
            is_http,
            address,
            port,
        )
        .await;
    }
    let target = Arc::new(target);
    let flow = match pass_pin(&runtime, &target).and_then(|pin| {
        runtime.begin_flow(pin, Protocol::Tcp, address, port, PacketAction::Pass, None)
    }) {
        Ok(flow) => flow,
        Err(error) => {
            ingress::failure(&mut socket, is_http, &error).await;
            return Err(error);
        }
    };
    let (origin, _admission) = match tcp(&runtime, &target).await {
        Ok(origin) => origin,
        Err(error) => {
            ingress::failure(&mut socket, is_http, &error).await;
            return Err(error);
        }
    };
    let live = || target.live(&runtime);
    if !live() {
        return Err(denied());
    }
    let operation = async {
        if let Some(request) = plain {
            // Share the existing single-request absolute-form HTTP adapter.
            let local = HttpOnce {
                socket,
                request: request.into(),
            };
            copy_pass_tcp(local, origin, &runtime, &flow, &live).await?;
        } else {
            if !live() {
                return Err(denied());
            }
            tokio::select! {
                biased;
                _ = revoked(&live) => return Err(denied()),
                result = ingress::success(&mut socket, is_http) => result?,
            }
            copy_pass_tcp(socket, origin, &runtime, &flow, &live).await?;
        }
        Ok(())
    };
    tokio::select! {
        biased;
        _ = revoked(&live) => Err(denied()),
        // Conservative bound for this initial standalone relay; domain pins
        // usually expire earlier. Never extend a lease silently.
        result = flow.guard(async {
            timeout(Duration::from_secs(60), operation).await.map_err(|_| ClientError::Timeout)?
        }) => result,
    }
}

/// Recheck after readiness and immediately before each actual datagram
/// syscall. WouldBlock is not a successful send and never queues a retry
/// after a datagram has been emitted.
/// Common physical UDP admission for ordinary and diagnostic flows.
/// The caller retains the lease and its independent policy/live checks.
async fn udp_origin(
    target: &Target,
    live: &(dyn Fn() -> bool + Sync),
) -> Result<(UdpSocket, carrier_socket::Lease), ClientError> {
    let (origin, admission) = tokio::select! {
        biased;
        _ = revoked(live) => return Err(denied()),
        result = timeout(Duration::from_secs(6),
            carrier_socket::dial_udp(target.scope.bind_address(), target.peer, true, |local| target.scope.matches_local(local))) =>
            result.map_err(|_| ClientError::Timeout)?.map_err(|error| {
                let error = error.into_io();
                if error.kind() == std::io::ErrorKind::PermissionDenied { denied() } else { ClientError::Io }
            })?,
    };
    if !live()
        || !origin
            .local_addr()
            .is_ok_and(|a| target.scope.matches_local(a))
    {
        return Err(denied());
    }
    Ok((origin, admission))
}

async fn send_udp(
    socket: &UdpSocket,
    bytes: &[u8],
    destination: Option<SocketAddr>,
    live: &(dyn Fn() -> bool + Sync),
    authorization: Option<(&FlowLease, PacketAction)>,
) -> Result<(), ClientError> {
    if bytes.len() > crate::protocol::MAX_DATAGRAM {
        return Err(ClientError::Protocol);
    }
    let send = async {
        let mut first_send = authorization
            .map(|(flow, action)| crate::routing::flow::FirstSend::new(Some(flow), action));
        udp_relay::send_checked(
            socket,
            bytes,
            destination,
            || {
                if !live() {
                    return Err(denied());
                }
                if let Some(send) = &mut first_send {
                    send.attempt()?;
                }
                Ok(())
            },
            |_| ClientError::Io,
        )
        .await
    };
    tokio::select! {
        biased;
        _ = revoked(live) => Err(denied()),
        result = timeout(REPLY_TIMEOUT, send) => result.map_err(|_| ClientError::Timeout)?,
    }
}

enum UdpDown {
    Socks {
        socket: Arc<UdpSocket>,
        source: SocketAddr,
        packet: Vec<u8>,
    },
    #[cfg(target_arch = "x86_64")]
    Tun {
        key: FlowKey,
        incarnation: u64,
        output: mpsc::Sender<NativeDatagram>,
        registrar: Arc<dyn carrier_socket::Registrar>,
    },
}

#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
struct NativeDatagram {
    registrar: Arc<dyn carrier_socket::Registrar>,
    key: FlowKey,
    incarnation: u64,
    data: Vec<u8>,
    runtime: Arc<Runtime>,
    target: Arc<Target>,
    flow: Arc<FlowLease>,
    delivery: Option<Arc<dpi::FallbackPolicy>>,
    ack: tokio::sync::oneshot::Sender<Result<(), ClientError>>,
}
#[cfg(target_arch = "x86_64")]
impl NativeDatagram {
    fn check(&self, key: FlowKey, incarnation: u64) -> Result<(), ClientError> {
        if key != self.key
            || incarnation != self.incarnation
            || incarnation == 0
            || self.ack.is_closed()
            || !self.target.live(&self.runtime)
            || self
                .delivery
                .as_ref()
                .is_some_and(|check| check.check().is_err())
        {
            return Err(denied());
        }
        self.flow
            .check_native_delivery(key, self.target.active.policy().digest())
    }

    // Staging is not delivery. Keep the receipt and exact payload until
    // the real ring owner has serialized and sent the corresponding frame.
    #[allow(dead_code)]
    fn stage(
        &self,
        key: FlowKey,
        incarnation: u64,
        stage: impl FnOnce(&[u8]) -> Result<(), ClientError>,
    ) -> Result<(), ClientError> {
        carrier_socket::with_captured_registrar(&self.registrar, || {
            self.check(key, incarnation)?;
            stage(&self.data)
        })
        .unwrap_or_else(|_| Err(denied()))
    }

    #[allow(dead_code)]
    fn deliver(
        &self,
        key: FlowKey,
        incarnation: u64,
        frame: &[u8],
        inject: impl FnOnce(&[u8]) -> Result<(), ClientError>,
    ) -> Result<(), ClientError> {
        carrier_socket::with_captured_registrar(&self.registrar, || {
            let meta = native_reply_meta(key, frame)?;
            if meta.flow.transport != Transport::Udp
                || meta.payload_len != self.data.len()
                || !frame.ends_with(&self.data)
            {
                return Err(denied());
            }
            // Validate the frame first, then reauthorize immediately before
            // the synchronous ring attempt. Full ring keeps the same receipt.
            self.check(key, incarnation)?;
            inject(frame)
        })
        .unwrap_or_else(|_| Err(denied()))
    }

    fn complete(self) {
        let _ = self.ack.send(Ok(()));
    }
}

impl UdpDown {
    #[allow(clippy::too_many_arguments)]
    async fn send(
        &mut self,
        runtime: &Arc<Runtime>,
        target: &Arc<Target>,
        flow: &Arc<FlowLease>,
        delivery: Option<&Arc<dpi::FallbackPolicy>>,
        address: &Address,
        port: u16,
        data: &[u8],
    ) -> Result<bool, ClientError> {
        let live = || {
            target.live(runtime)
                && flow.check_delivery().is_ok()
                && delivery.is_none_or(|check| check.check().is_ok())
        };
        if !live() {
            return Err(denied());
        }
        if data.len() > crate::protocol::MAX_DATAGRAM {
            return Ok(false);
        }
        match self {
            Self::Socks {
                socket,
                source,
                packet,
            } => {
                if !udp_relay::encode_socks_into(packet, address, port, data) {
                    return Ok(false);
                }
                send_udp(socket, packet, Some(*source), &live, None).await?;
                Ok(true)
            }
            #[cfg(target_arch = "x86_64")]
            Self::Tun {
                key,
                incarnation,
                output,
                registrar,
            } => {
                let (ack, receipt) = tokio::sync::oneshot::channel();
                let operation = async {
                    // Reserve before allocating/copying the payload.
                    let slot = output.reserve().await.map_err(|_| denied())?;
                    if !live() {
                        return Err(denied());
                    }
                    slot.send(NativeDatagram {
                        registrar: registrar.clone(),
                        key: *key,
                        incarnation: *incarnation,
                        data: data.to_vec(),
                        runtime: runtime.clone(),
                        target: target.clone(),
                        flow: flow.clone(),
                        delivery: delivery.cloned(),
                        ack,
                    });
                    receipt.await.map_err(|_| denied())?
                };
                tokio::select! {
                    biased;
                    _ = revoked(&live) => Err(denied()),
                    result = timeout(REPLY_TIMEOUT, operation) => result.map_err(|_| ClientError::Timeout)?.map(|()| true),
                }
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
async fn relay_tun_udp(
    runtime: Arc<Runtime>,
    target: NativeTarget,
    queued: mpsc::Receiver<Vec<u8>>,
    output: mpsc::Sender<NativeDatagram>,
) -> Result<(), ClientError> {
    if target.diagnostic.is_some() {
        return tun_diagnostic::relay_udp(runtime, target, queued, output).await;
    }
    let NativeTarget {
        key,
        incarnation,
        address,
        cancellation,
        diagnostic: _,
    } = target;
    if key.transport != Transport::Udp
        || !runtime.native_tun
        || !carrier_socket::active()
        || output.max_capacity() > udp_relay::QUEUE
        || queued.max_capacity() > udp_relay::QUEUE
    {
        return Err(denied());
    }
    let active = runtime.snapshot()?;
    let registrar = carrier_socket::capture_registrar().ok_or_else(denied)?;
    relay_udp(
        runtime,
        active,
        address,
        key.destination.port(),
        Some(key),
        Some(cancellation),
        UdpDown::Tun {
            key,
            incarnation,
            output,
            registrar,
        },
        queued,
    )
    .await
}

async fn udp_flow(
    runtime: Arc<Runtime>,
    active: Arc<Active>,
    socket: Arc<UdpSocket>,
    source: SocketAddr,
    address: Address,
    port: u16,
    queued: mpsc::Receiver<Vec<u8>>,
) -> Result<(), ClientError> {
    relay_udp(
        runtime,
        active,
        address,
        port,
        None,
        None,
        UdpDown::Socks {
            socket,
            source,
            packet: Vec::new(),
        },
        queued,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn relay_udp(
    runtime: Arc<Runtime>,
    active: Arc<Active>,
    address: Address,
    port: u16,
    native: Option<FlowKey>,
    cancellation: Option<FlowCancellation>,
    mut down: UdpDown,
    mut queued: mpsc::Receiver<Vec<u8>>,
) -> Result<(), ClientError> {
    if runtime.native_tun != native.is_some() || native.is_some() != cancellation.is_some() {
        return Err(denied());
    }
    let current = || {
        runtime.live() && active.live() && cancellation.as_ref().is_none_or(FlowCancellation::live)
    };
    let first = tokio::select! {
        biased;
        _ = revoked(&current) => return Err(denied()),
        first = queued.recv() => match first { Some(first) => first, None => return Ok(()) },
    };
    let mut observer = dpi::udp::Observer::default();
    let strategy = UdpStrategy::select(
        &address,
        port,
        &observer.outgoing(&first),
        &first,
        active.document().anti_dpi.consent.direct_dpi_stun,
    );
    let target = runtime
        .target(
            &active,
            &address,
            port,
            strategy.is_some(),
            native.map(|key| key.destination.is_ipv4()),
            cancellation.as_ref(),
        )
        .await?;
    if target.decision == Decision::Modify {
        return modify_udp(
            runtime.clone(),
            Arc::new(target),
            down,
            address,
            port,
            native,
            strategy.ok_or_else(denied)?,
            first,
            queued,
        )
        .await;
    }
    let target = Arc::new(target);
    let pin = pass_pin(&runtime, &target)?;
    let flow = Arc::new(runtime.begin_flow(
        pin,
        Protocol::Udp,
        address.clone(),
        port,
        PacketAction::Pass,
        native,
    )?);
    let live = || target.live(&runtime) && flow.check_live(PacketAction::Pass).is_ok();
    let (origin, _admission) = udp_origin(&target, &live).await?;
    send_udp(
        &origin,
        &first,
        None,
        &live,
        Some((&flow, PacketAction::Pass)),
    )
    .await?;
    runtime
        .control
        .uploaded
        .fetch_add(first.len() as u64, Ordering::Relaxed);
    flow.guard(connected_udp_loop(
        &runtime,
        &target,
        &flow,
        &origin,
        &address,
        port,
        &mut down,
        &mut queued,
        PacketAction::Pass,
        ConnectedUdp::ProductionPass,
    ))
    .await
}

enum ConnectedUdp {
    ProductionPass,
    #[cfg(target_arch = "x86_64")]
    Diagnostic(Option<(dpi::udp::BindingTransactions, dpi::udp::BindingStrategy)>),
}

/// Common bounded connected-datagram pump. Diagnostic transactions and
/// production statistics remain separate; the caller owns first-flight
/// validation, actual emission proof, socket admission and flow commitment.
#[allow(clippy::too_many_arguments)]
async fn connected_udp_loop(
    runtime: &Arc<Runtime>,
    target: &Arc<Target>,
    flow: &Arc<FlowLease>,
    origin: &UdpSocket,
    address: &Address,
    port: u16,
    down: &mut UdpDown,
    queued: &mut mpsc::Receiver<Vec<u8>>,
    action: PacketAction,
    mut mode: ConnectedUdp,
) -> Result<(), ClientError> {
    let live = || target.live(runtime) && flow.check_live(action).is_ok();
    let production = matches!(mode, ConnectedUdp::ProductionPass);
    let activity = udp_relay::Activity::new();
    let mut buffer = vec![0; 65536];
    activity.touch();
    loop {
        tokio::select! {
            biased;
            _ = revoked(&live) => return Err(denied()),
            _ = activity.expire(), if production => return Ok(()),
            outgoing = queued.recv() => {
                let Some(data) = outgoing else { return Ok(()) };
                if !live() { return Err(denied()); }
                let wire = match &mut mode {
                    #[cfg(target_arch = "x86_64")]
                    ConnectedUdp::Diagnostic(Some((transactions, strategy))) => {
                        if !transactions.admit(&data) { return Err(denied()); }
                        dpi::udp::prepare_binding(&data, *strategy).ok_or_else(denied)?
                    }
                    _ => std::borrow::Cow::Borrowed(data.as_slice()),
                };
                send_udp(origin, &wire, None, &live, Some((flow.as_ref(), action))).await?;
                if production {
                    runtime.control.uploaded.fetch_add(data.len() as u64, Ordering::Relaxed);
                    activity.touch();
                }
            }
            received = origin.recv(&mut buffer) => {
                let count = received.map_err(|_| ClientError::Io)?;
                if production && runtime.native_tun {
                    let _ = runtime.native_udp_pass_rx.try_update(
                        Ordering::Relaxed, Ordering::Relaxed, |n| Some(n.saturating_add(1)));
                }
                if !live() { return Err(denied()); }
                if !production && count > crate::protocol::MAX_DATAGRAM { continue; }
                #[cfg(target_arch = "x86_64")]
                if let ConnectedUdp::Diagnostic(Some((transactions, _))) = &mut mode {
                    if !transactions.accept(&buffer[..count]) { continue; }
                }
                let delivered = down.send(runtime, target, flow, None, address, port, &buffer[..count]).await?;
                if production && delivered {
                    runtime.control.downloaded.fetch_add(count as u64, Ordering::Relaxed);
                    activity.touch();
                }
            }
        }
    }
}

/// The same bounded reverse-delivery adapter for both selected Modify
/// paths. Production carries its additional evidence-backed delivery pin;
/// diagnostic flow liveness already includes its one-shot reservation.
#[allow(clippy::too_many_arguments)]
async fn forward_modified_udp(
    runtime: &Arc<Runtime>,
    target: &Arc<Target>,
    flow: &Arc<FlowLease>,
    delivery: Option<&Arc<dpi::FallbackPolicy>>,
    address: &Address,
    port: u16,
    sink: &mut UdpDown,
    mut rx: mpsc::Receiver<Vec<u8>>,
) -> Result<(), ClientError> {
    while let Some(data) = rx.recv().await {
        // A filtered datagram is not a successful delivery. The same
        // sink owns the SOCKS syscall or exact TUN ring receipt.
        let _delivered = sink
            .send(runtime, target, flow, delivery, address, port, &data)
            .await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn modify_udp(
    runtime: Arc<Runtime>,
    target: Arc<Target>,
    mut sink: UdpDown,
    address: Address,
    port: u16,
    native: Option<FlowKey>,
    strategy: UdpStrategy,
    first: Vec<u8>,
    queued: mpsc::Receiver<Vec<u8>>,
) -> Result<(), ClientError> {
    let Address::Dns(name) = &address else {
        return Err(denied());
    };
    let live = || target.live(&runtime);
    let (engine, pin) = modify_engine(&runtime, &target, native.is_some())?;
    let flow = Arc::new(runtime.begin_flow(
        pin.clone(),
        Protocol::Udp,
        address.clone(),
        port,
        PacketAction::Modify,
        native,
    )?);
    let verified = tokio::select! {
        biased;
        _ = revoked(&live) => return Err(denied()),
        result = async {
            let _permit = timeout(Duration::from_secs(6), runtime.resolver_slots.production(1))
                .await.map_err(|_| ClientError::Timeout)?.map_err(|_| denied())?;
            engine.open_standalone_udp(name, port, &[target.peer.ip()], &pin, strategy).await
        } => result?.ok_or_else(denied)?,
    };
    runtime.control.note_udp_prepared(verified.strategy);
    let delivery = Arc::new(verified.fallback_policy());
    let (tx, rx) = mpsc::channel::<Vec<u8>>(udp_relay::QUEUE);
    let down = forward_modified_udp(
        &runtime,
        &target,
        &flow,
        Some(&delivery),
        &address,
        port,
        &mut sink,
        rx,
    );
    tokio::select! {
        biased;
        _ = revoked(&live) => Err(denied()),
        result = flow.guard(async {
            tokio::try_join!(udp_relay::relay_standalone_verified(Box::new(verified), first, queued, tx, &flow), down)?;
            Ok(())
        }) => result,
    }
}

async fn association(
    runtime: Arc<Runtime>,
    active: Arc<Active>,
    mut control: TcpStream,
    requested: Address,
    port: u16,
) -> Result<(), ClientError> {
    let peer = control.peer_addr().map_err(|_| ClientError::Io)?;
    let local = control.local_addr().map_err(|_| ClientError::Io)?;
    if !runtime.live()
        || !active.live()
        || !active.document().anti_dpi.consent.direct_egress
        || !peer.ip().is_loopback()
        || !local.ip().is_loopback()
        || !udp_relay::valid_associate(&requested, peer.ip())
    {
        ingress::failure(&mut control, false, &denied()).await;
        return Err(denied());
    }
    let socket = Arc::new(
        carrier_socket::bind_plain_udp(SocketAddr::new(local.ip(), 0))
            .await
            .map_err(|_| ClientError::Io)?,
    );
    let bound = socket.local_addr().map_err(|_| ClientError::Io)?;
    let mut pinned = (port != 0).then(|| SocketAddr::new(peer.ip(), port));
    let live = || runtime.live() && active.live();
    if !live() {
        return Err(denied());
    }
    timeout(
        REPLY_TIMEOUT,
        control.write_all(&udp_relay::associate_reply(bound)),
    )
    .await
    .map_err(|_| ClientError::Timeout)?
    .map_err(|_| ClientError::Io)?;
    let mut flows =
        HashMap::<(Address, u16), (mpsc::Sender<Vec<u8>>, udp_relay::FlowLifetime)>::new();
    let mut tasks = JoinSet::new();
    let mut buffer = vec![0; 65536];
    let mut control_byte = [0; 1];
    let result = loop {
        tokio::select! {
            biased;
            _ = revoked(&live) => break Err(denied()),
            read = control.read(&mut control_byte) => break match read {
                Ok(0) => Ok(()), _ => Err(ClientError::Protocol),
            },
            _ = tasks.join_next(), if !tasks.is_empty() => {
                flows.retain(|_, (_, lifetime)| !lifetime.finished());
            }
            received = socket.recv_from(&mut buffer) => {
                let (count, source) = match received {
                    Ok(value) => value, Err(_) => break Err(ClientError::Io),
                };
                if !live() { break Err(denied()); }
                if source.ip() != peer.ip() || pinned.is_some_and(|p| p != source) {
                    continue;
                }
                let Some((address, port, data)) = udp_relay::parse_socks(&buffer[..count]) else { continue };
                pinned.get_or_insert(source);
                let key = (address, port);
                flows.retain(|_, (_, lifetime)| !lifetime.finished());
                if let Some((queue, _)) = flows.get(&key) {
                    // Congestion drops this datagram, never retries it.
                    let _ = queue.try_send(data.to_vec());
                    continue;
                }
                if tasks.len() >= udp_relay::MAX_FLOWS { continue; }
                let (queue, receiver) = mpsc::channel(udp_relay::QUEUE);
                if queue.try_send(data.to_vec()).is_err() { continue; }
                let (lifetime, completion) = udp_relay::FlowLifetime::new();
                flows.insert(key.clone(), (queue, lifetime));
                let relay = udp_flow(runtime.clone(), active.clone(), socket.clone(), source, key.0, key.1, receiver);
                tasks.spawn(crate::traffic::STANDALONE_METER.scope(runtime.control.modify_meter.clone(), async move {
                    let _completion = completion;
                    relay.await
                }));
            }
        }
    };
    tasks.shutdown().await;
    result
}

async fn serve(
    runtime: Arc<Runtime>,
    http: &TcpListener,
    socks: &TcpListener,
) -> Result<(), ClientError> {
    let slots = Arc::new(Semaphore::new(LOCAL_LIMIT));
    let mut tasks = JoinSet::new();
    let live = || runtime.live();
    let result = loop {
        let (socket, is_http) = tokio::select! {
            biased;
            _ = revoked(&live) => break Err(denied()),
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
            result = http.accept() => match result {
                Ok((s, _)) => (s, true), Err(_) => break Err(ClientError::Io),
            },
            result = socks.accept() => match result {
                Ok((s, _)) => (s, false), Err(_) => break Err(ClientError::Io),
            },
        };
        if !live() {
            break Err(denied());
        }
        if let Ok(slot) = slots.clone().try_acquire_owned() {
            let runtime = runtime.clone();
            tasks.spawn(async move {
                let _slot = slot;
                let counter = runtime.control.enter();
                if crate::traffic::STANDALONE_METER
                    .scope(
                        runtime.control.modify_meter.clone(),
                        handle(runtime.clone(), socket, is_http),
                    )
                    .await
                    .is_err()
                {
                    counter.failure();
                }
            });
        }
    };
    // Revocation lets nested associations drain their owned workers rather
    // than aborting the parent while an inner JoinSet still owns sockets.
    runtime.revoke();
    while tasks.join_next().await.is_some() {}
    result
}

/// Windows WinINet lifecycle. The two listeners are reserved before apply,
/// both retained through CAS restore, and bounded flow cleanup precedes
/// release of the shared owner. No fake SmartTheia profile or carrier.
#[cfg(feature = "client-runtime")]
pub(crate) async fn run(candidate: Candidate, expected: [u8; 32]) -> Result<(), ClientError> {
    let (control, commands) = Control::channel().map_err(|_| ClientError::Configuration)?;
    run_controlled(candidate, expected, control, commands, None, None).await
}

#[cfg(feature = "client-runtime")]
pub(crate) async fn run_controlled(
    candidate: Candidate,
    expected: [u8; 32],
    control: Arc<Control>,
    commands: mpsc::Receiver<Command>,
    review: Option<crate::windows_system_proxy::ApplyReview>,
    publish: Option<bool>,
) -> Result<(), ClientError> {
    let outcome = run_inner(
        candidate,
        expected,
        control.clone(),
        commands,
        review,
        publish,
    )
    .await;
    control.set_phase(if outcome.is_ok() {
        Phase::Stopped
    } else {
        Phase::Failed
    });
    outcome
}

async fn diagnostic(runtime: Arc<Runtime>, job: Job) {
    let active = match runtime.snapshot() {
        Ok(active) => active,
        Err(error) => {
            let _ = job
                .updates
                .send(DiagnosticUpdate::Done(Err(error.to_string())));
            return;
        }
    };
    let ready = || runtime.live() && active.live() && runtime.control.matches(job.binding);
    let result = job
        .plan
        .run_owned(
            job.confirmation,
            RunContext {
                active: &active,
                epoch: runtime.epoch,
                roots: &runtime.roots,
                cancel: &job.cancel,
                ready: &ready,
                permits: Some(&runtime.resolver_slots),
            },
            |cells| {
                let _ = job.updates.send(DiagnosticUpdate::Cells(cells.to_vec()));
            },
        )
        .await
        .map_err(|error| error.to_string());
    let _ = job.updates.send(DiagnosticUpdate::Done(result));
}

#[cfg(feature = "client-runtime")]
async fn run_inner(
    candidate: Candidate,
    expected: [u8; 32],
    control: Arc<Control>,
    mut commands: mpsc::Receiver<Command>,
    review: Option<crate::windows_system_proxy::ApplyReview>,
    publish: Option<bool>,
) -> Result<(), ClientError> {
    if candidate.digest() != expected
        || candidate.document().anti_dpi.ingress_mode != crate::config::IngressMode::SystemProxy
    {
        return Err(ClientError::Configuration);
    }
    let reservation = crate::windows_system_proxy::ReservedProxy::acquire()
        .map_err(|_| ClientError::SystemProxy)?;
    let settings = &candidate.document().anti_dpi;
    if !settings.consent.direct_egress || settings.resolver.is_none() {
        return Err(ClientError::Configuration);
    }
    // Publish only while the real WinINet owner reservation is held.
    // CLI Connect still requires prior application; TUI explicitly reviews
    // the same policy and OS scope in its single Connect confirmation.
    if let Some(enroll) = publish {
        if enroll
            && candidate
                .floor_absent()
                .map_err(|_| ClientError::Configuration)?
        {
            candidate.enroll(expected)
        } else {
            candidate.apply(expected)
        }
        .map_err(|_| ClientError::Configuration)?;
    }
    let control_path = candidate.path().to_path_buf();
    let active = candidate
        .activate()
        .map_err(|_| ClientError::Configuration)?;
    if !active.document().anti_dpi.consent.direct_egress
        || active.document().anti_dpi.resolver.is_none()
    {
        return Err(ClientError::Configuration);
    }
    let epoch = network_scope::generation().ok_or_else(denied)?;
    let roots = crate::net::tls::native_roots();
    if roots.is_empty() {
        return Err(ClientError::Tls);
    }
    let active = Arc::new(active);
    let runtime = Arc::new(Runtime {
        active: RwLock::new(active.clone()),
        epoch,
        roots,
        resolver_slots: crate::net::probe::PriorityBudget::new(),
        flows: FlowTable::standalone(),
        tun_evidence: dpi::StandaloneEvidence::new(),
        native_tun: false,
        native_guard: None,
        native_udp_pass_rx: AtomicU64::new(0),
        control: control.clone(),
    });
    let config = &active.document().anti_dpi.proxy;
    let http = super::bind_proxy_listener(&config.http_listen).await?;
    let socks = super::bind_proxy_listener(&config.socks5_listen).await?;
    if !active.live() || control.stop.load(Ordering::Acquire) {
        return Err(denied());
    }
    let bind = http.local_addr().map_err(|_| ClientError::Io)?;
    let ipc = crate::windows_control::WindowsServer::bind_standalone(control_path, control.clone())
        .map_err(|_| ClientError::Configuration)?;
    let mut owner = reservation
        .apply(bind, review)
        .map_err(|_| ClientError::SystemProxy)?;
    if owner.verify().is_err() {
        return Err(ClientError::SystemProxy);
    }
    control.set_phase(Phase::Connected);
    runtime.publication_status();
    let mut jobs = JoinSet::new();
    let ipc_serving = ipc.serve();
    tokio::pin!(ipc_serving);
    let (restored, outcome, cleanup) = {
        let serving = serve(runtime.clone(), &http, &socks);
        tokio::pin!(serving);
        let not_stopped = || !control.stop.load(Ordering::Acquire);
        let (outcome, ended) = loop {
            tokio::select! {
                biased;
                signal = tokio::signal::ctrl_c() =>
                    break (signal.map_err(|_| ClientError::Io), false),
                _ = revoked(&not_stopped) => break (Ok(()), false),
                result = &mut serving => break (if control.stop.load(Ordering::Acquire) { Ok(()) } else { result }, true),
                _ = jobs.join_next(), if !jobs.is_empty() => {},
                _ = &mut ipc_serving => break (Err(ClientError::SystemProxy), false),
                Some(command) = commands.recv() => match command {
                    Command::Diagnose(job) => {
                        if jobs.is_empty() && runtime.live() && owner.verify().is_ok() {
                            jobs.spawn(diagnostic(runtime.clone(), job));
                        } else {
                            let _ = job.updates.send(DiagnosticUpdate::Done(Err("Diagnostic already active or proxy owner unavailable".into())));
                        }
                    }
                    Command::Apply { prior, candidate, expected, reply } => {
                        let result = if owner.verify().is_ok() && runtime.live() && control.matches(prior) {
                            runtime.apply(candidate, expected)
                        } else { Err("Proxy ownership lost".into()) };
                        let _ = reply.send(result);
                    }
                    Command::Disconnect { prior, reply, ack } => {
                        if owner.verify().is_ok() && control.matches(prior) {
                            control.disconnect();
                            let _ = reply.send(Ok(()));
                            // Admission is closed immediately. Wait briefly for the
                            // protected IPC response, never for a remote peer.
                            let _ = timeout(Duration::from_secs(1), ack).await;
                            break (Ok(()), false);
                        }
                        let _ = reply.send(Err("Proxy ownership or instance changed".into()));
                    }
                },
                _ = tokio::time::sleep(Duration::from_millis(250)) => {
                    runtime.publication_status();
                    if !runtime.live() || owner.verify().is_err() {
                        break (Err(ClientError::SystemProxy), false);
                    }
                }
            }
        };
        control.set_phase(Phase::Stopping);
        runtime.revoke();
        commands.close();
        while let Ok(command) = commands.try_recv() {
            match command {
                Command::Diagnose(job) => {
                    let _ = job
                        .updates
                        .send(DiagnosticUpdate::Done(Err("Proxy session stopped".into())));
                }
                Command::Apply { reply, .. } | Command::Disconnect { reply, .. } => {
                    let _ = reply.send(Err("Proxy session stopped".into()));
                }
            }
        }
        let restored = owner.restore_held().map_err(|_| ClientError::SystemProxy);
        let cleanup = if ended {
            Ok(())
        } else {
            timeout(Duration::from_secs(2), &mut serving)
                .await
                .map(|_| ())
                .map_err(|_| ClientError::Timeout)
        };
        (restored, outcome, cleanup)
    };
    let job_cleanup = timeout(Duration::from_secs(2), async {
        while jobs.join_next().await.is_some() {}
    })
    .await;
    if job_cleanup.is_err() {
        jobs.shutdown().await;
    }
    drop(http);
    drop(socks);
    if restored.is_err() {
        owner.abandon_after_conflict();
    } else {
        drop(owner);
    }
    restored
        .and(outcome)
        .and(cleanup)
        .and(job_cleanup.map_err(|_| ClientError::Timeout))
}

// The machine-owner path is intentionally distinct from the ordinary
// WinINet owner. It shares the relay actor, but never applies proxy settings.
#[cfg(target_arch = "x86_64")]
pub(crate) async fn run_owned_tun(
    active: Arc<Active>,
    expected: [u8; 32],
    mut owner: routing::windows_guard::owner::MachineOwner,
    mut store: routing::tun_ledger::store::Store,
    control: Arc<Control>,
    mut commands: mpsc::Receiver<Command>,
    stop_requested: impl Fn() -> bool + Clone + Send + Sync + 'static,
) -> Result<(), ClientError> {
    let (result, explicit_release) = {
        let (ring, capture, registrar) = owner.parts().map_err(|_| denied())?;
        let monitor = registrar.clone();
        let guard: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new({
            let stop_requested = stop_requested.clone();
            move || !stop_requested() && monitor.verify_live().is_ok()
        });
        let (diagnostics, diagnostic_rx) = mpsc::channel(1);
        let serving = tun_actor::serve_wintun(
            active,
            expected,
            control.clone(),
            ring,
            capture,
            &mut store,
            registrar,
            guard,
            diagnostic_rx,
        );
        tokio::pin!(serving);
        let mut explicit_release = false;
        let result = loop {
            tokio::select! {
                biased;
                result = &mut serving => break result,
                command = commands.recv() => {
                    match command {
                        Some(Command::Disconnect { prior, reply, ack }) => {
                            if !control.matches(prior) {
                                let _ = reply.send(Err("TUN owner or policy changed".into()));
                                continue;
                            }
                            // The caller must independently obtain scope-release
                            // confirmation before sending this owner command.
                            explicit_release = true;
                            control.disconnect();
                            let _ = reply.send(Ok(()));
                            // Stop the actor and revoke carrier authority
                            // while the protected IPC reply drains. A slow
                            // or disconnected controller cannot postpone
                            // revocation until its acknowledgement timeout.
                            let (stopped, _) = tokio::join!(
                                &mut serving,
                                timeout(Duration::from_secs(1), ack),
                            );
                            break stopped;
                        }
                        Some(Command::Apply { reply, .. }) => {
                            let _ = reply.send(Err("Disconnect and review the new TUN policy before Apply".into()));
                        }
                        Some(Command::Diagnose(job)) => {
                            if !control.matches(job.binding) || !control.ready() {
                                let _ = job.updates.send(DiagnosticUpdate::Done(Err("TUN owner changed".into())));
                            } else if let Err(error) = diagnostics.try_send(job) {
                                let job = error.into_inner();
                                let _ = job.updates.send(DiagnosticUpdate::Done(Err("TUN diagnostic queue busy or closed".into())));
                            }
                        }
                        None => {
                            control.disconnect();
                            break timeout(Duration::from_secs(3), &mut serving).await
                                .map_err(|_| ClientError::Timeout)?;
                        }
                    }
                }
            }
        };
        (result, explicit_release)
    };
    control.set_phase(Phase::Stopping);
    let result = result.and_then(|_| {
        if explicit_release && !stop_requested() {
            owner.release(stop_requested).map_err(|_| denied())
        } else {
            Err(denied())
        }
    });
    control.set_phase(if result.is_ok() {
        Phase::Stopped
    } else {
        Phase::Failed
    });
    result
}

#[cfg(all(test, windows))]
mod proxy_contract_tests {
    use super::*;
    use std::{fs, path::PathBuf};

    struct Fixture(PathBuf);

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    async fn socks_request(proxy: SocketAddr, command: u8, port: u16) -> TcpStream {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0; 2];
        stream.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        let mut request = vec![5, command, 0, 1, 127, 0, 0, 1];
        request.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&request).await.unwrap();
        stream
    }

    // Exercise actual ingress workers and the saved policy authority.
    // The local peer is deliberately forbidden by the public-address ACL.
    // This is a negative System Proxy fixture, not a Modify or WinINet test.
    #[tokio::test]
    async fn standalone_proxy_denies_private_targets_and_drains_on_revocation() {
        timeout(Duration::from_secs(8), async {
            let directory = Fixture(std::env::temp_dir().join(format!(
                "theia-standalone-proxy-contract-{}",
                std::process::id()
            )));
            fs::create_dir(&directory.0).unwrap();
            let path = directory.0.join("anti-dpi.toml");
            let source = include_str!("../../../../examples/anti-dpi.toml")
                .replace("direct_egress = false", "direct_egress = true");
            fs::write(&path, &source).unwrap();
            let candidate = Candidate::read(&path).unwrap();
            candidate.enroll(candidate.digest()).unwrap();
            let active = Arc::new(candidate.activate().unwrap());
            let (control, _commands) = Control::channel().unwrap();
            control.set_phase(Phase::Connected);
            let runtime = Arc::new(Runtime {
                active: RwLock::new(active.clone()),
                epoch: network_scope::generation().unwrap(),
                roots: crate::pki::TrustRoots::empty(),
                resolver_slots: crate::net::probe::PriorityBudget::new(),
                flows: FlowTable::standalone(),
                tun_evidence: dpi::StandaloneEvidence::new(),
                native_tun: false,
                native_guard: None,
                native_udp_pass_rx: AtomicU64::new(0),
                control: control.clone(),
            });
            runtime.publication_status();
            assert!(control.status().admitting);
            let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let http_addr = http.local_addr().unwrap();
            let socks_addr = socks.local_addr().unwrap();
            let forbidden = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = forbidden.local_addr().unwrap().port();
            let forbidden_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let udp_port = forbidden_udp.local_addr().unwrap().port();
            let serving = tokio::spawn({
                let runtime = runtime.clone();
                async move { serve(runtime, &http, &socks).await }
            });

            for request in [
                format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
                format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
            ] {
                let mut http_client = TcpStream::connect(http_addr).await.unwrap();
                http_client.write_all(request.as_bytes()).await.unwrap();
                let mut response = Vec::new();
                http_client.read_to_end(&mut response).await.unwrap();
                assert_eq!(
                    response,
                    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                );
            }

            for field in [
                "Expect: 100-continue",
                "Upgrade: websocket",
                "Connection: Host",
            ] {
                let mut http_client = TcpStream::connect(http_addr).await.unwrap();
                http_client
                    .write_all(
                        format!(
                    "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{field}\r\n\r\n"
                )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                let mut response = Vec::new();
                http_client.read_to_end(&mut response).await.unwrap();
                assert_eq!(response, super::super::ingress::HTTP_BAD);
            }

            let mut tcp = socks_request(socks_addr, 1, port).await;
            let mut reply = [0; 10];
            tcp.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, [5, 2, 0, 1, 0, 0, 0, 0, 0, 0]);

            // A real association can be established, but it does not
            // authorize delivery to a private destination.
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut association =
                socks_request(socks_addr, 3, udp.local_addr().unwrap().port()).await;
            association.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply[..8], &[5, 0, 0, 1, 127, 0, 0, 1]);
            let relay =
                SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([reply[8], reply[9]])));
            let mut datagram = vec![0, 0, 0, 1, 127, 0, 0, 1];
            datagram.extend_from_slice(&udp_port.to_be_bytes());
            datagram.extend_from_slice(b"forbidden-payload");
            udp.send_to(&datagram, relay).await.unwrap();

            // A SOCKS UDP denial has no response on the control stream.
            // Join a real relay worker with an independently queued first
            // datagram so cancellation cannot masquerade as policy denial.
            let (queue, receiver) = mpsc::channel(1);
            queue.send(b"forbidden-payload".to_vec()).await.unwrap();
            drop(queue);
            let result = udp_flow(
                runtime.clone(),
                active.clone(),
                Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
                udp.local_addr().unwrap(),
                Address::V4([127, 0, 0, 1]),
                udp_port,
                receiver,
            )
            .await;
            assert!(matches!(
                result,
                Err(ClientError::Open(ErrorCode::PolicyDenied))
            ));

            // Policy-file changes latch revocation. Restoring the original
            // bytes must not resurrect the open association or old authority.
            fs::write(
                &path,
                source.replace("direct_egress = true", "direct_egress = false"),
            )
            .unwrap();
            let mut closed = Vec::new();
            association.read_to_end(&mut closed).await.unwrap();
            assert!(closed.is_empty());
            fs::write(&path, &source).unwrap();
            assert!(!active.live());
            runtime.publication_status();
            assert!(!control.status().admitting);
            control.disconnect();
            assert!(serving.await.unwrap().is_err());
            assert_eq!(control.status().active, 0);
            assert_eq!(control.status().uploaded, 0);
            assert_eq!(control.status().downloaded, 0);
            assert_eq!(control.strategy_counts(), [0; 6]);
            assert!(timeout(Duration::from_millis(100), forbidden.accept())
                .await
                .is_err());
            let mut received = [0; 64];
            assert!(matches!(
                forbidden_udp.try_recv_from(&mut received),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
            ));
            assert!(TcpStream::connect(http_addr).await.is_err());
            assert!(TcpStream::connect(socks_addr).await.is_err());
        })
        .await
        .expect("standalone proxy denial/revocation deadline");
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod native_output_tests {
    use super::*;

    #[test]
    fn ring_reply_cannot_relabel_another_tuple_or_transport() {
        let key = FlowKey {
            source: "192.0.2.1:41000".parse().unwrap(),
            destination: "192.0.2.2:53".parse().unwrap(),
            transport: Transport::Udp,
            interface: 7,
        };
        let mut frame = [0u8; 28];
        frame[0] = 0x45;
        frame[2..4].copy_from_slice(&28u16.to_be_bytes());
        frame[9] = 17;
        frame[12..16].copy_from_slice(&[192, 0, 2, 2]);
        frame[16..20].copy_from_slice(&[192, 0, 2, 1]);
        frame[20..22].copy_from_slice(&53u16.to_be_bytes());
        frame[22..24].copy_from_slice(&41000u16.to_be_bytes());
        frame[24..26].copy_from_slice(&8u16.to_be_bytes());
        assert_eq!(native_reply_meta(key, &frame).unwrap().payload_len, 0);
        let mut other = key;
        other.source.set_port(41001);
        assert!(native_reply_meta(other, &frame).is_err());
        other = key;
        other.transport = Transport::Tcp;
        assert!(native_reply_meta(other, &frame).is_err());
        other = key;
        other.interface = 0;
        assert!(native_reply_meta(other, &frame).is_err());
        frame[16] = 198;
        assert!(native_reply_meta(key, &frame).is_err());
    }
}
