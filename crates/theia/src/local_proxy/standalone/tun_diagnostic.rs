//! Native diagnostic application and egress for one protected owner.
//! No caller-supplied socket, raw packet, physical address or policy override.
//! The actor must observe the exact reserved tuple and successfully return a
//! payload through its owned Wintun ring before application evidence counts.
use super::*;
use crate::{
    anti_dpi::diagnostic::{self, CellResult, CellStatus, Column, Reason},
    anti_dpi::session::Job as DiagnosticJob,
    routing::dpi::diagnostic::{self as probe, Failure, Observation, UdpObservation},
};
use routing::tun_ledger::{self, dns as virtual_dns, Family};
use std::sync::{atomic::AtomicBool, Mutex};
use tokio::net::TcpSocket;

use diagnostic::{CELL_BUDGET as CELL, JOB_BUDGET as JOB};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Receipt {
    peer: SocketAddr,
    source: IpAddr,
    decision: Decision,
    modified: bool,
}

/// A comparison never changes physical endpoint, source, network generation
/// or the original DNS lease. A fresh per-flow DNS resolution must agree
/// with the group's original pin; it cannot silently replace it.
#[derive(Clone, Copy)]
struct ComparisonPin {
    peer: SocketAddr,
    scope: network_scope::Scope,
    expires: Instant,
    single_use: bool,
}

#[derive(Default)]
struct ComparisonState {
    pin: Option<ComparisonPin>,
    stale: bool,
}

#[derive(Default)]
struct ComparisonGroup(Mutex<ComparisonState>);

impl ComparisonGroup {
    fn current(&self) -> bool {
        self.0.lock().is_ok_and(|state| {
            !state.stale
                && state
                    .pin
                    .as_ref()
                    .is_none_or(|pin| Instant::now() < pin.expires)
        })
    }

    fn observe(&self, candidate: ComparisonPin) -> Result<(), ClientError> {
        let mut state = self.0.lock().map_err(|_| denied())?;
        let now = Instant::now();
        if state.stale
            || now >= candidate.expires
            || state.pin.as_ref().is_some_and(|pin| {
                pin.single_use
                    || now >= pin.expires
                    || pin.peer != candidate.peer
                    || pin.scope != candidate.scope
            })
        {
            state.stale = true;
            return Err(denied());
        }
        if state.pin.is_none() {
            state.pin = Some(candidate);
        }
        Ok(())
    }
}

#[derive(Default)]
struct Evidence {
    incarnation: Option<u64>,
    emitted: Option<Receipt>,
    delivered: bool,
    policy_mismatch: bool,
}

pub(super) struct Reservation {
    key: FlowKey,
    name: String,
    column: Option<Column>,
    group: Option<Arc<ComparisonGroup>>,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
    retired: AtomicBool,
    evidence: Mutex<Evidence>,
}
impl Reservation {
    pub(super) fn live(&self) -> bool {
        !self.cancel.load(Ordering::Acquire)
            && !self.retired.load(Ordering::Acquire)
            && Instant::now() < self.deadline
            && self.group.as_ref().is_none_or(|group| group.current())
    }
    fn claim(&self, incarnation: u64, name: Option<&str>) -> Result<(), ClientError> {
        if !self.live()
            || incarnation == 0
            || (self.column.is_some() && name != Some(self.name.as_str()))
            || (self.column.is_none() && name.is_some())
        {
            return Err(denied());
        }
        let mut state = self.evidence.lock().map_err(|_| denied())?;
        if state.incarnation.is_some() {
            return Err(denied());
        }
        state.incarnation = Some(incarnation);
        Ok(())
    }
    pub(super) fn dns_name(&self, name: &str) -> bool {
        self.live() && self.column.is_none() && self.name == name
    }
    fn mismatch(&self) {
        if let Ok(mut state) = self.evidence.lock() {
            state.policy_mismatch = true;
        }
    }
    fn emitted(
        &self,
        incarnation: u64,
        target: &Target,
        modified: bool,
    ) -> Result<(), ClientError> {
        let column = self.column.ok_or_else(denied)?;
        if !self.live()
            || modified != column.modifies()
            || target.decision != expected_decision(column)
        {
            return Err(denied());
        }
        let mut state = self.evidence.lock().map_err(|_| denied())?;
        if state.incarnation != Some(incarnation) || state.emitted.is_some() {
            return Err(denied());
        }
        state.emitted = Some(Receipt {
            peer: target.peer,
            source: target.scope.bind_address().ip(),
            decision: target.decision,
            modified,
        });
        Ok(())
    }
    /// Called only by the owning ring actor after try_send and ticket commit.
    pub(super) fn delivered(&self, key: FlowKey, incarnation: u64) -> Result<(), ClientError> {
        if !self.live() || key != self.key {
            return Err(denied());
        }
        let mut state = self.evidence.lock().map_err(|_| denied())?;
        if state.incarnation != Some(incarnation)
            || (self.column.is_some() && state.emitted.is_none())
        {
            return Err(denied());
        }
        state.delivered = true;
        Ok(())
    }
    fn receipt(&self) -> Option<Receipt> {
        let state = self.evidence.lock().ok()?;
        (self.live() && state.delivered)
            .then_some(state.emitted)
            .flatten()
    }
    // A verified send is evidence of an attempted transformation, not of
    // reverse delivery or a successful application exchange.
    fn emission(&self) -> Option<Receipt> {
        self.evidence.lock().ok()?.emitted
    }

    fn dns_delivered(&self) -> bool {
        self.live()
            && self.column.is_none()
            && self.evidence.lock().is_ok_and(|state| state.delivered)
    }
    fn policy_mismatch(&self) -> bool {
        self.evidence
            .lock()
            .is_ok_and(|state| state.policy_mismatch)
    }
}

/// One exclusive application socket at a time. The machine actor alone
/// claims a reservation from observed L3 ingress. No production flow may
/// borrow a diagnostic action by matching only a hostname or destination.
pub(super) struct Registry {
    capture: tun_actor::Capture,
    slot: Mutex<Option<Arc<Reservation>>>,
}
pub(super) struct Registration(Arc<Reservation>);
impl Drop for Registration {
    fn drop(&mut self) {
        self.0.retired.store(true, Ordering::Release);
    }
}
impl Registry {
    pub(super) fn new(capture: tun_actor::Capture) -> Self {
        Self {
            capture,
            slot: Mutex::new(None),
        }
    }
    fn source(&self, family: Family) -> IpAddr {
        match family {
            Family::V4 => self.capture.source4,
            Family::V6 => self.capture.source6,
        }
    }

    fn resolver(&self, family: Family) -> IpAddr {
        match family {
            Family::V4 => self.capture.dns4,
            Family::V6 => self.capture.dns6,
        }
    }

    fn reserve(
        &self,
        key: FlowKey,
        name: &str,
        column: Option<Column>,
        group: Option<Arc<ComparisonGroup>>,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Registration, ClientError> {
        let family = if key.source.is_ipv4() {
            Family::V4
        } else {
            Family::V6
        };
        let valid_kind = match column {
            Some(column) => {
                key.destination.port() == column.port()
                    && matches!(
                        (column, key.transport),
                        (Column::Tcp(_), Transport::Tcp) | (Column::Udp(_, _), Transport::Udp)
                    )
                    && tun_ledger::alias_family(key.destination.ip()) == Some(family)
            }
            None => {
                key.destination == SocketAddr::new(self.resolver(family), 53)
                    && key.transport == Transport::Udp
            }
        };
        if !valid_kind
            || column.is_some() != group.is_some()
            || group.as_ref().is_some_and(|group| !group.current())
            || key.interface != self.capture.interface
            || key.source.ip() != self.source(family)
            || key.source.port() == 0
            || key.source == key.destination
            || name.is_empty()
            || cancel.load(Ordering::Acquire)
            || Instant::now() >= deadline
        {
            return Err(denied());
        }
        let mut slot = self.slot.lock().map_err(|_| denied())?;
        if slot.as_ref().is_some_and(|old| old.live()) {
            return Err(denied());
        }
        let reservation = Arc::new(Reservation {
            key,
            name: name.to_owned(),
            column,
            group,
            cancel,
            deadline,
            retired: AtomicBool::new(false),
            evidence: Mutex::new(Evidence::default()),
        });
        *slot = Some(reservation.clone());
        Ok(Registration(reservation))
    }
    pub(super) fn claim(
        &self,
        key: FlowKey,
        incarnation: u64,
        name: Option<&str>,
    ) -> Result<Option<Arc<Reservation>>, ClientError> {
        let slot = self.slot.lock().map_err(|_| denied())?;
        let Some(reservation) = slot.as_ref().filter(|r| r.key == key) else {
            return Ok(None);
        };
        // A retired matching tuple is never converted into another diagnostic.
        reservation.claim(incarnation, name)?;
        Ok(Some(reservation.clone()))
    }
    fn policy_mismatch(&self) -> bool {
        self.slot
            .lock()
            .is_ok_and(|slot| slot.as_ref().is_some_and(|r| r.policy_mismatch()))
    }
    fn emission(&self) -> Option<Receipt> {
        self.slot.lock().ok()?.as_ref()?.emission()
    }

    pub(super) fn retire(&self) {
        if let Ok(slot) = self.slot.lock() {
            if let Some(reservation) = slot.as_ref() {
                reservation.retired.store(true, Ordering::Release);
            }
        }
    }
}

fn expected_decision(column: Column) -> Decision {
    if column.modifies() {
        Decision::Modify
    } else {
        Decision::Pass
    }
}

async fn exact_target(
    runtime: &Arc<Runtime>,
    native: &NativeTarget,
    column: Column,
    reservation: &Arc<Reservation>,
) -> Result<Arc<Target>, ClientError> {
    let Address::Dns(name) = &native.address else {
        return Err(denied());
    };
    let active = runtime.snapshot()?;
    let consent = &active.document().anti_dpi.consent;
    if !runtime.native_tun
        || !carrier_socket::active()
        || reservation.column != Some(column)
        || reservation.name != *name
        || native.key.destination.port() != column.port()
        || !reservation.live()
        || (column.modifies() && !consent.direct_dpi)
        || (column.protocol() == diagnostic::Protocol::Stun && !consent.direct_dpi_stun)
    {
        return Err(denied());
    }
    let live = || runtime.live() && active.live() && reservation.live();
    let mut target = tokio::select! {
        biased;
        _ = revoked(&live) => return Err(denied()),
        result = runtime.target_for(&active, &native.address, column.port(), true, Some(native.key.destination.is_ipv4()), true) => result?,
    };
    if target.decision != expected_decision(column) {
        reservation.mismatch();
        return Err(denied());
    }
    let pins = target.pins.as_ref().ok_or_else(denied)?;
    reservation
        .group
        .as_ref()
        .ok_or_else(denied)?
        .observe(ComparisonPin {
            peer: target.peer,
            scope: target.scope,
            expires: pins.expires_at(),
            single_use: pins.single_use(),
        })?;
    target.diagnostic = Some(reservation.clone());
    if !target.live(runtime) {
        return Err(denied());
    }
    Ok(Arc::new(target))
}
fn diagnostic_pin(
    runtime: &Arc<Runtime>,
    target: &Arc<Target>,
    column: Column,
) -> Result<PolicyLease, ClientError> {
    if !column.modifies() {
        return pass_pin(runtime, target);
    }
    let digest = target.active.policy().digest();
    let runtime = runtime.clone();
    let target = target.clone();
    PolicyState::standalone(
        digest,
        Arc::new(move || {
            target.live(&runtime) && target.active.document().anti_dpi.consent.direct_dpi
        }),
        column.protocol() == diagnostic::Protocol::Stun,
    )
    .pin(digest)
}

/// Unlike production automatic selection this relay has exactly one
/// explicitly reviewed strategy and no shared strategy cache or counters.
pub(super) async fn relay_tcp<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    runtime: Arc<Runtime>,
    native: NativeTarget,
    mut stream: T,
    ready: tokio::sync::oneshot::Sender<NativeTcpPermit>,
) -> Result<(), ClientError> {
    let reservation = native.diagnostic.as_ref().ok_or_else(denied)?;
    let Some(column @ Column::Tcp(strategy)) = reservation.column else {
        return Err(denied());
    };
    let target = exact_target(&runtime, &native, column, reservation).await?;
    let pin = diagnostic_pin(&runtime, &target, column)?;
    let action = if column.modifies() {
        PacketAction::Modify
    } else {
        PacketAction::Pass
    };
    let flow = Arc::new(runtime.flows.begin_native_diagnostic(
        pin,
        native.key,
        native.address.clone(),
        action,
    )?);
    let live = || target.live(&runtime) && flow.check_live(action).is_ok();
    let (origin, _admission) = tcp(&runtime, &target).await?;
    let mut life = publish_tcp_permit(
        ready,
        &runtime,
        &target,
        &flow,
        native.key,
        native.incarnation,
        action,
        None,
    )?;
    let result = tokio::select! {
        biased;
        _ = revoked(&live) => Err(denied()),
        result = async {
            let (prefix, name) = dpi::read_tcp_hint(&mut stream).await?;
            if name.as_deref() != Some(reservation.name.as_str()) { return Err(denied()); }
            if let Some(strategy) = strategy {
                let wire = dpi::transform_tcp(&prefix, &reservation.name, strategy)
                    .ok_or_else(denied)?;
                let check = || if live() { Ok(()) } else { Err(denied()) };
                let emitted = || reservation.emitted(native.incarnation, &target, true);
                return dpi::relay_diagnostic_modify(stream, origin, prefix.len(), wire, &flow, &check, &emitted).await;
            }
            let mut origin = GuardedIo::new(origin, &live).with_flow(&flow, action);
            origin.write_all(&prefix).await.map_err(|_| ClientError::Io)?;
            reservation.emitted(native.incarnation, &target, false)?;
            let mut app = GuardedIo::new(stream, &live).with_flow(&flow, action);
            copy_native_tcp(&mut app, &mut origin, &live).await
        } => result,
    };
    life.drained = result.is_ok();
    result
}

fn udp_first(column: Column, address: &Address, first: &[u8]) -> Result<Vec<Vec<u8>>, ClientError> {
    use crate::{quic_core::wire::Version, routing::dpi::udp::BindingStrategy};
    let Column::Udp(requested, protocol) = column else {
        return Err(denied());
    };
    let expected = match protocol {
        diagnostic::Protocol::QuicV1 => UdpStrategy::Quic(Version::V1),
        diagnostic::Protocol::QuicV2 => UdpStrategy::Quic(Version::V2),
        diagnostic::Protocol::Stun => UdpStrategy::StunBinding(BindingStrategy::Fingerprint),
        _ => return Err(denied()),
    };
    if requested.is_some_and(|value| value != expected) {
        return Err(denied());
    }
    let Address::Dns(name) = address else {
        return Err(denied());
    };
    // Direct validates the actual protocol and name without demanding
    // transformability. Modify alone is subject to no-op rejection.
    let parts = match expected {
        UdpStrategy::Quic(version) => {
            if requested.is_some() {
                dpi::transform_quic_initial(first, name, version).ok_or_else(denied)?
            } else {
                if !dpi::matches_quic_initial(first, name, version) {
                    return Err(denied());
                }
                vec![first.to_vec()]
            }
        }
        UdpStrategy::StunBinding(BindingStrategy::Fingerprint) => {
            let strategy = if requested.is_some() {
                BindingStrategy::Fingerprint
            } else {
                BindingStrategy::Plain
            };
            vec![dpi::udp::prepare_binding(first, strategy)
                .ok_or_else(denied)?
                .into_owned()]
        }
        _ => return Err(denied()),
    };
    if parts.is_empty()
        || parts.len() > 3
        || parts
            .iter()
            .any(|part| part.is_empty() || part.len() > crate::protocol::MAX_DATAGRAM)
        || (column.modifies() && parts.len() == 1 && parts[0].as_slice() == first)
    {
        return Err(denied());
    }
    Ok(parts)
}

pub(super) async fn relay_udp(
    runtime: Arc<Runtime>,
    native: NativeTarget,
    mut queued: mpsc::Receiver<Vec<u8>>,
    output: mpsc::Sender<NativeDatagram>,
) -> Result<(), ClientError> {
    use dpi::udp::{BindingStrategy, BindingTransactions};
    let reservation = native.diagnostic.as_ref().ok_or_else(denied)?;
    let Some(column @ Column::Udp(_, _)) = reservation.column else {
        return Err(denied());
    };
    let target = exact_target(&runtime, &native, column, reservation).await?;
    let pin = diagnostic_pin(&runtime, &target, column)?;
    let action = if column.modifies() {
        PacketAction::Modify
    } else {
        PacketAction::Pass
    };
    let flow = Arc::new(runtime.flows.begin_native_diagnostic(
        pin,
        native.key,
        native.address.clone(),
        action,
    )?);
    let live = || target.live(&runtime) && flow.check_live(action).is_ok();
    let first = tokio::select! {
        biased;
        _ = revoked(&live) => return Err(denied()),
        data = queued.recv() => data.ok_or_else(denied)?,
    };
    let (origin, _admission) = udp_origin(&target, &live).await?;
    let registrar = carrier_socket::capture_registrar().ok_or_else(denied)?;
    let mut sink = UdpDown::Tun {
        key: native.key,
        incarnation: native.incarnation,
        output,
        registrar,
    };
    if let Column::Udp(Some(strategy), _) = column {
        let Address::Dns(name) = &native.address else {
            return Err(denied());
        };
        // Same first-flight and receive deadlines as production Modify.
        let check = || if live() { Ok(()) } else { Err(denied()) };
        let emitted = || reservation.emitted(native.incarnation, &target, true);
        let (tx, rx) = mpsc::channel::<Vec<u8>>(udp_relay::QUEUE);
        let down = forward_modified_udp(
            &runtime,
            &target,
            &flow,
            None,
            &native.address,
            column.port(),
            &mut sink,
            rx,
        );
        return tokio::select! {
            biased;
            _ = revoked(&live) => Err(denied()),
            result = async {
                tokio::try_join!(
                    udp_relay::relay_diagnostic_modify(&origin, name, strategy, first, queued, tx, &flow, &check, &emitted),
                    down,
                )?;
                Ok(())
            } => result,
        };
    }
    let parts = udp_first(column, &native.address, &first)?;
    let stun = column.protocol() == diagnostic::Protocol::Stun;
    let mut transactions = BindingTransactions::default();
    if stun && !transactions.admit(&first) {
        return Err(denied());
    }
    flow.commit(action)?;
    for part in &parts {
        send_udp(&origin, part, None, &live, None).await?;
    }
    reservation.emitted(native.incarnation, &target, column.modifies())?;
    let binding = stun.then_some((
        transactions,
        if column.modifies() {
            BindingStrategy::Fingerprint
        } else {
            BindingStrategy::Plain
        },
    ));
    connected_udp_loop(
        &runtime,
        &target,
        &flow,
        &origin,
        &native.address,
        column.port(),
        &mut sink,
        &mut queued,
        action,
        ConnectedUdp::Diagnostic(binding),
    )
    .await
}

fn dns_query(name: &str, family: Family) -> Result<Vec<u8>, Failure> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut id = [0; 2];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| Failure::Protocol)?;
    virtual_dns::diagnostic_query(name, family, id).ok_or(Failure::Protocol)
}

fn exclusive_udp(source: IpAddr) -> Result<UdpSocket, Failure> {
    if carrier_socket::active() {
        return Err(Failure::Denied);
    }
    routing::windows_carrier::bind_carrier_udp(SocketAddr::new(source, 0)).map_err(probe::udp_io)
}
fn key(
    registry: &Registry,
    source: SocketAddr,
    destination: SocketAddr,
    transport: Transport,
) -> FlowKey {
    FlowKey {
        source,
        destination,
        transport,
        interface: registry.capture.interface,
    }
}
#[derive(Debug, PartialEq, Eq)]
enum AliasFailure {
    Dns(dns::DnsError),
    CaptureUnconfirmed,
}

impl From<Failure> for AliasFailure {
    fn from(error: Failure) -> Self {
        Self::Dns(match error {
            Failure::Denied => dns::DnsError::PolicyDenied,
            Failure::Timeout => dns::DnsError::Timeout,
            Failure::Network => dns::DnsError::Transport,
            Failure::Tls => dns::DnsError::Tls,
            Failure::Protocol => dns::DnsError::Malformed,
            Failure::Unavailable => dns::DnsError::ResolverFailure,
        })
    }
}

fn virtual_dns_result(query: &[u8], reply: &[u8]) -> Result<IpAddr, AliasFailure> {
    match virtual_dns::diagnostic_answer(query, reply) {
        Some(virtual_dns::DiagnosticAnswer::Address(ip)) => Ok(ip),
        Some(virtual_dns::DiagnosticAnswer::NoAddress) => {
            Err(AliasFailure::Dns(dns::DnsError::NoAddress))
        }
        Some(virtual_dns::DiagnosticAnswer::Refused) => {
            Err(AliasFailure::Dns(dns::DnsError::PolicyDenied))
        }
        Some(virtual_dns::DiagnosticAnswer::Unavailable) => {
            Err(AliasFailure::Dns(dns::DnsError::ResolverFailure))
        }
        None => Err(AliasFailure::Dns(dns::DnsError::Malformed)),
    }
}

async fn resolve_alias(
    registry: &Registry,
    name: &str,
    family: Family,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<IpAddr, AliasFailure> {
    let socket = exclusive_udp(registry.source(family))?;
    let local = socket.local_addr().map_err(probe::udp_io)?;
    let peer = SocketAddr::new(registry.resolver(family), 53);
    let registration = registry
        .reserve(
            key(registry, local, peer, Transport::Udp),
            name,
            None,
            None,
            cancel,
            deadline,
        )
        .map_err(|_| Failure::Denied)?;
    socket.connect(peer).await.map_err(probe::udp_io)?;
    let query = dns_query(name, family)?;
    if socket.send(&query).await.map_err(probe::udp_io)? != query.len() {
        return Err(Failure::Network.into());
    }
    let mut response = [0; 512];
    let n = socket.recv(&mut response).await.map_err(probe::udp_io)?;
    if !registration.0.dns_delivered() {
        return Err(AliasFailure::CaptureUnconfirmed);
    }
    virtual_dns_result(&query, &response[..n])
}

#[allow(clippy::too_many_arguments)]
async fn tcp_application(
    socket: TcpSocket,
    peer: SocketAddr,
    local: SocketAddr,
    name: &str,
    roots: &rustls::RootCertStore,
    live: &(dyn Fn() -> bool + Sync),
    connected: &AtomicBool,
    verified: &AtomicBool,
) -> Result<u16, Failure> {
    if !live() {
        return Err(Failure::Denied);
    }
    let stream = socket.connect(peer).await.map_err(probe::udp_io)?;
    if stream.local_addr().map_err(probe::udp_io)? != local
        || stream.peer_addr().map_err(probe::udp_io)? != peer
    {
        return Err(Failure::Denied);
    }
    connected.store(true, Ordering::Release);
    probe::https_application(stream, name, roots, live, verified).await
}
fn captured_failure(cell: &mut CellResult, emission: Receipt, failure: Failure) {
    // Never mark an application or inbound network stage as passed without
    // the ring receipt. The outbound write can still be reported truthfully.
    (cell.status, cell.reason) = diagnostic::failure_status(failure);
    apply_receipt(cell, emission);
}

fn no_receipt(cell: &mut CellResult, reservation: &Reservation, failure: Option<Failure>) {
    if reservation.policy_mismatch() {
        cell.status = CellStatus::PolicyDenied;
        cell.reason = Reason::TunPolicyMismatch;
    } else if let (Some(emission), Some(failure)) = (reservation.emission(), failure) {
        captured_failure(cell, emission, failure);
    } else {
        diagnostic::stopped(cell, Reason::TunCaptureUnconfirmed);
    }
}
fn apply_receipt(cell: &mut CellResult, receipt: Receipt) {
    cell.endpoint = Some(receipt.peer);
    cell.source = Some(receipt.source);
    cell.policy_action = Some(receipt.decision);
    cell.actual_modification = Some(receipt.modified);
}
#[allow(clippy::too_many_arguments)]
async fn execute_cell(
    runtime: &Arc<Runtime>,
    registry: &Registry,
    column: Column,
    cell: &mut CellResult,
    cancel: Arc<AtomicBool>,
    group: &Arc<ComparisonGroup>,
    group_family: &mut Option<Family>,
    deadline: Instant,
    live: &(dyn Fn() -> bool + Sync),
) -> Result<(), Failure> {
    let name = cell.domain.clone();
    // Select the family before any target application flow. Only an
    // exact NOERROR/NODATA from the captured virtual resolver permits
    // trying AAAA; refusal, SERVFAIL, cancellation or missing proof do not.
    let first_family = group_family.unwrap_or(Family::V4);
    let mut resolved = resolve_alias(registry, &name, first_family, cancel.clone(), deadline).await;
    if group_family.is_none()
        && first_family == Family::V4
        && matches!(&resolved, Err(AliasFailure::Dns(dns::DnsError::NoAddress)))
        && live()
    {
        resolved = resolve_alias(registry, &name, Family::V6, cancel.clone(), deadline).await;
    }
    let alias = match resolved {
        Ok(alias) => alias,
        Err(AliasFailure::Dns(error)) => {
            diagnostic::dns_failed(cell, error);
            return Ok(());
        }
        Err(AliasFailure::CaptureUnconfirmed) => {
            diagnostic::stopped(cell, Reason::TunCaptureUnconfirmed);
            return Ok(());
        }
    };
    if !live() {
        return Err(Failure::Denied);
    }
    let family = tun_ledger::alias_family(alias).ok_or(Failure::Protocol)?;
    if group_family.is_some_and(|old| old != family) {
        return Err(Failure::Denied);
    }
    *group_family = Some(family);
    let peer = SocketAddr::new(alias, column.port());
    let verified = AtomicBool::new(false);
    match column {
        Column::Tcp(_) => {
            let socket = match family {
                Family::V4 => TcpSocket::new_v4(),
                Family::V6 => TcpSocket::new_v6(),
            }
            .map_err(probe::udp_io)?;
            routing::windows_carrier::prepare_carrier_tcp(&socket).map_err(probe::udp_io)?;
            socket
                .bind(SocketAddr::new(registry.source(family), 0))
                .map_err(probe::udp_io)?;
            let local = socket.local_addr().map_err(probe::udp_io)?;
            let registration = registry
                .reserve(
                    key(registry, local, peer, Transport::Tcp),
                    &name,
                    Some(column),
                    Some(group.clone()),
                    cancel,
                    deadline,
                )
                .map_err(|_| Failure::Denied)?;
            let connected = AtomicBool::new(false);
            cell.attempts = 1;
            let result = tcp_application(
                socket,
                peer,
                local,
                &name,
                &runtime.roots,
                live,
                &connected,
                &verified,
            )
            .await;
            if let Some(receipt) = registration.0.receipt() {
                diagnostic::apply_observation(
                    cell,
                    Observation {
                        connected: connected.load(Ordering::Acquire),
                        verified_tls: verified.load(Ordering::Acquire),
                        transformed: receipt.modified,
                        result,
                    },
                    column.modifies(),
                );
                apply_receipt(cell, receipt);
            } else {
                no_receipt(cell, &registration.0, result.err());
            }
        }
        Column::Udp(_, protocol) => {
            let socket = exclusive_udp(registry.source(family))?;
            let local = socket.local_addr().map_err(probe::udp_io)?;
            let registration = registry
                .reserve(
                    key(registry, local, peer, Transport::Udp),
                    &name,
                    Some(column),
                    Some(group.clone()),
                    cancel,
                    deadline,
                )
                .map_err(|_| Failure::Denied)?;
            socket.connect(peer).await.map_err(probe::udp_io)?;
            cell.attempts = 1;
            let result = match protocol {
                diagnostic::Protocol::Stun => probe::captured_stun_application(&socket, live)
                    .await
                    .map(|_| None),
                diagnostic::Protocol::QuicV1 | diagnostic::Protocol::QuicV2 => {
                    let version = if protocol == diagnostic::Protocol::QuicV1 {
                        crate::quic_core::wire::Version::V1
                    } else {
                        crate::quic_core::wire::Version::V2
                    };
                    probe::captured_h3_application(
                        socket,
                        local,
                        peer,
                        &name,
                        version,
                        &runtime.roots,
                        live,
                        |_| {
                            verified.store(true, Ordering::Release);
                            Ok(())
                        },
                    )
                    .await
                }
                _ => Err(Failure::Protocol),
            };
            if let Some(receipt) = registration.0.receipt() {
                diagnostic::apply_udp_observation(
                    cell,
                    UdpObservation {
                        received: true,
                        verified_tls: verified.load(Ordering::Acquire),
                        transformed: receipt.modified,
                        rtt: None,
                        result,
                    },
                    column.modifies(),
                );
                apply_receipt(cell, receipt);
            } else {
                no_receipt(cell, &registration.0, result.err());
            }
        }
    }
    Ok(())
}

pub(super) async fn run_job(runtime: Arc<Runtime>, registry: Arc<Registry>, job: DiagnosticJob) {
    let Ok(active) = runtime.snapshot() else {
        let _ = job
            .updates
            .send(DiagnosticUpdate::Done(Err("TUN owner unavailable".into())));
        return;
    };
    let context = || {
        runtime.live()
            && runtime.control.matches(job.binding)
            && job.plan.tun_authorized(job.confirmation, &active)
    };
    if !context() || carrier_socket::active() {
        let _ = job.updates.send(DiagnosticUpdate::Done(Err(
            "TUN diagnostic owner or plan changed".into(),
        )));
        return;
    }
    let job_deadline = Instant::now() + JOB;
    let mut cells: Vec<CellResult> = Vec::new();
    let mut group = Arc::new(ComparisonGroup::default());
    let mut group_key = None;
    let mut group_family = None;
    let mut group_start = 0;
    for (column, mut cell) in job.plan.tun_cells() {
        let key = (cell.domain.clone(), column.protocol());
        if group_key.as_ref() != Some(&key) {
            if !group.current() {
                for cell in &mut cells[group_start..] {
                    cell.stale = true;
                }
            }
            group = Arc::new(ComparisonGroup::default());
            group_key = Some(key);
            group_family = None;
            group_start = cells.len();
        }
        if !context() || !group.current() {
            diagnostic::stopped(&mut cell, Reason::ContextChanged);
        } else if job.cancel.load(Ordering::Acquire) {
            diagnostic::stopped(&mut cell, Reason::Cancelled);
        } else if Instant::now() >= job_deadline {
            diagnostic::stopped(&mut cell, Reason::Budget);
        } else if cell.reason == Reason::None {
            if column.modifies() && !active.document().anti_dpi.consent.direct_dpi {
                cell.status = CellStatus::PolicyDenied;
                cell.reason = Reason::ProtectiveDenial;
                if job
                    .updates
                    .send(DiagnosticUpdate::Cells(vec![cell.clone()]))
                    .is_err()
                {
                    return;
                }
                cells.push(cell);
                continue;
            }
            let start = Instant::now();
            let deadline = (start + CELL).min(job_deadline);
            let context_live = || context() && !job.cancel.load(Ordering::Acquire);
            let live = || context_live() && Instant::now() < deadline;
            let result = tokio::select! {
                biased;
                _ = revoked(&context_live) => Err(Failure::Denied),
                _ = tokio::time::sleep_until(deadline) => Err(Failure::Timeout),
                result = execute_cell(&runtime,&registry,column,&mut cell,job.cancel.clone(),&group,&mut group_family,deadline,&live) => result,
            };
            let mismatch = registry.policy_mismatch();
            let emission = registry.emission();
            registry.retire();
            if !context() || !group.current() {
                diagnostic::stopped(&mut cell, Reason::ContextChanged);
            } else if job.cancel.load(Ordering::Acquire) {
                diagnostic::stopped(&mut cell, Reason::Cancelled);
            } else if Instant::now() >= job_deadline {
                diagnostic::stopped(&mut cell, Reason::Budget);
            } else if let Err(error) = result {
                if mismatch && cell.attempts != 0 {
                    cell.status = CellStatus::PolicyDenied;
                    cell.reason = Reason::TunPolicyMismatch;
                } else if let Some(emission) = emission.filter(|_| cell.attempts != 0) {
                    captured_failure(&mut cell, emission, error);
                } else if cell.attempts == 0 && error == Failure::Timeout {
                    diagnostic::dns_failed(&mut cell, dns::DnsError::Timeout);
                } else {
                    diagnostic::stopped(&mut cell, Reason::TunCaptureUnconfirmed);
                }
            }
            cell.duration_ms = start.elapsed().as_millis();
        }
        if job
            .updates
            .send(DiagnosticUpdate::Cells(vec![cell.clone()]))
            .is_err()
        {
            return;
        }
        cells.push(cell);
    }
    if !group.current() {
        for cell in &mut cells[group_start..] {
            cell.stale = true;
        }
    }
    if !context() {
        for cell in &mut cells {
            cell.stale = true;
        }
    }
    let _ = job
        .updates
        .send(DiagnosticUpdate::Done(Ok(job.plan.tun_report(cells))));
}

#[cfg(test)]
mod tests {
    use super::*;
    fn registry() -> Registry {
        Registry::new(tun_actor::Capture {
            interface: 7,
            source4: "198.18.127.1".parse().unwrap(),
            source6: "fd54:6865:6961:ffff::1".parse().unwrap(),
            dns4: "198.18.127.2".parse().unwrap(),
            dns6: "fd54:6865:6961:ffff::2".parse().unwrap(),
        })
    }
    #[test]
    fn comparison_never_switches_peer_scope_or_expired_pin() {
        let pin = ComparisonPin {
            peer: "1.1.1.1:443".parse().unwrap(),
            scope: network_scope::Scope::fixture("192.0.2.1:0".parse().unwrap(), 1),
            expires: Instant::now() + CELL,
            single_use: false,
        };
        let group = ComparisonGroup::default();
        assert!(group.observe(pin).is_ok());
        assert!(group.observe(pin).is_ok());
        assert!(group
            .observe(ComparisonPin {
                peer: "8.8.8.8:443".parse().unwrap(),
                ..pin
            })
            .is_err());
        assert!(!group.current());
        assert!(group.observe(pin).is_err());

        let group = ComparisonGroup::default();
        assert!(group.observe(pin).is_ok());
        assert!(group
            .observe(ComparisonPin {
                scope: network_scope::Scope::fixture("192.0.2.1:0".parse().unwrap(), 2),
                ..pin
            })
            .is_err());
        assert!(!group.current());

        let group = ComparisonGroup::default();
        assert!(group
            .observe(ComparisonPin {
                expires: Instant::now(),
                ..pin
            })
            .is_err());
        assert!(!group.current());
        let group = ComparisonGroup::default();
        assert!(group
            .observe(ComparisonPin {
                single_use: true,
                ..pin
            })
            .is_ok());
        assert!(group.observe(pin).is_err());
    }

    #[test]
    fn virtual_dns_failures_require_exact_question_and_transaction() {
        let query = dns_query("www.youtube.com", Family::V4).unwrap();
        let mut reply = query.clone();
        reply[2..12].copy_from_slice(&[0x81, 0x85, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            virtual_dns_result(&query, &reply),
            Err(AliasFailure::Dns(dns::DnsError::PolicyDenied))
        );
        reply[3] = 0x82;
        assert_eq!(
            virtual_dns_result(&query, &reply),
            Err(AliasFailure::Dns(dns::DnsError::ResolverFailure))
        );
        reply[3] = 0x80;
        assert_eq!(
            virtual_dns_result(&query, &reply),
            Err(AliasFailure::Dns(dns::DnsError::NoAddress))
        );
        reply[0] ^= 1;
        assert_eq!(
            virtual_dns_result(&query, &reply),
            Err(AliasFailure::Dns(dns::DnsError::Malformed))
        );
    }

    #[test]
    fn exact_tuple_claim_is_one_shot_and_dns_requires_actual_ring_delivery() {
        let registry = registry();
        let tuple = key(
            &registry,
            "198.18.127.1:41000".parse().unwrap(),
            "198.18.127.2:53".parse().unwrap(),
            Transport::Udp,
        );
        let cancel = Arc::new(AtomicBool::new(false));
        let reg = registry
            .reserve(
                tuple,
                "www.youtube.com",
                None,
                None,
                cancel.clone(),
                Instant::now() + CELL,
            )
            .unwrap();
        let mut other = tuple;
        other.interface += 1;
        assert!(registry.claim(other, 1, None).unwrap().is_none());
        assert!(registry.claim(tuple, 0, None).is_err());
        let claimed = registry.claim(tuple, 1, None).unwrap().unwrap();
        assert!(registry.claim(tuple, 2, None).is_err());
        assert!(claimed.dns_name("www.youtube.com"));
        assert!(!claimed.dns_name("other.example.com"));
        assert!(!reg.0.dns_delivered());
        assert!(claimed.delivered(other, 1).is_err());
        assert!(claimed.delivered(tuple, 2).is_err());
        claimed.delivered(tuple, 1).unwrap();
        assert!(reg.0.dns_delivered());
        cancel.store(true, Ordering::Release);
        assert!(!reg.0.dns_delivered());
        assert!(claimed.delivered(tuple, 1).is_err());
    }
    #[test]
    fn virtual_dns_response_requires_exact_transaction_question_and_alias_pool() {
        let query = dns_query("www.youtube.com", Family::V4).unwrap();
        let mut response = query.clone();
        response[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 198, 18, 0, 1]);
        assert_eq!(
            virtual_dns_result(&query, &response).ok(),
            Some("198.18.0.1".parse().unwrap())
        );
        response[0] ^= 1;
        assert!(virtual_dns_result(&query, &response).ok().is_none());
        response[0] ^= 1;
        let n = response.len();
        response[n - 4..].copy_from_slice(&[1, 1, 1, 1]);
        assert!(virtual_dns_result(&query, &response).ok().is_none());
        assert_eq!(
            tun_ledger::alias_family("198.18.0.0".parse().unwrap()),
            None
        );
        assert_eq!(
            tun_ledger::alias_family("198.18.16.0".parse().unwrap()),
            Some(Family::V4)
        );
        assert_eq!(
            tun_ledger::alias_family("198.18.16.1".parse().unwrap()),
            None
        );
    }
    #[test]
    fn ipv6_virtual_dns_and_reservation_keep_exact_family() {
        let query = dns_query("www.youtube.com", Family::V6).unwrap();
        assert_eq!(&query[query.len() - 4..], &[0, 28, 0, 1]);
        let alias: std::net::Ipv6Addr = "fd54:6865:6961::1".parse().unwrap();
        let mut reply = query.clone();
        reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 0, 0, 16]);
        reply.extend_from_slice(&alias.octets());
        assert_eq!(virtual_dns_result(&query, &reply), Ok(IpAddr::V6(alias)));
        let last = reply.len() - 1;
        reply[last] = 0;
        assert!(virtual_dns_result(&query, &reply).is_err());
        let registry = registry();
        let group = Arc::new(ComparisonGroup::default());
        let tuple = key(
            &registry,
            SocketAddr::new(registry.capture.source6, 42000),
            SocketAddr::new(alias.into(), 443),
            Transport::Tcp,
        );
        let mut mixed = tuple;
        mixed.source = SocketAddr::new(registry.capture.source4, 42000);
        let cancel = Arc::new(AtomicBool::new(false));
        let deadline = Instant::now() + CELL;
        assert!(registry
            .reserve(
                mixed,
                "www.youtube.com",
                Some(Column::Tcp(None)),
                Some(group.clone()),
                cancel.clone(),
                deadline
            )
            .is_err());
        let registration = registry
            .reserve(
                tuple,
                "www.youtube.com",
                Some(Column::Tcp(None)),
                Some(group),
                cancel,
                deadline,
            )
            .unwrap();
        assert!(registry
            .claim(tuple, 1, Some("www.youtube.com"))
            .unwrap()
            .is_some());
        assert!(registration.0.receipt().is_none());
    }

    #[test]
    fn quic_direct_accepts_complete_initial_without_further_transform() {
        use crate::{quic_core::wire::Version, reality_quic_wire as wire};
        let name = "example.org";
        let address = Address::Dns(name.into());
        for (version, protocol) in [
            (Version::V1, diagnostic::Protocol::QuicV1),
            (Version::V2, diagnostic::Protocol::QuicV2),
        ] {
            let hello = dpi::packet_test_quic_hello(name);
            let input = wire::test_initial(version.wire(), &hello);
            // Existing packet regression independently verifies the split
            // preserves packet length, identity and the complete transcript.
            let parts = dpi::transform_quic_initial(&input, name, version).unwrap();
            assert_eq!(parts.len(), 1);
            let split = &parts[0];
            assert_ne!(split, &input);
            assert!(dpi::transform_quic_initial(split, name, version).is_none());
            assert_eq!(
                udp_first(Column::Udp(None, protocol), &address, split).unwrap(),
                parts
            );
            assert!(udp_first(
                Column::Udp(Some(UdpStrategy::Quic(version)), protocol),
                &address,
                split
            )
            .is_err());
            assert!(udp_first(
                Column::Udp(None, protocol),
                &Address::Dns("wrong.example".into()),
                split
            )
            .is_err());
        }
    }

    #[test]
    fn six_strategy_payloads_cross_shared_l3_stack_and_transform_exactly() {
        for ipv6 in [false, true] {
            six_strategy_roundtrips(ipv6);
        }
    }

    fn six_strategy_roundtrips(ipv6: bool) {
        use crate::routing::tun_stack::flow_stack::{tests::diagnostic_roundtrip, Transport as L3};
        use crate::{quic_core::wire::Version, reality_quic_wire as wire};
        use dpi::udp::BindingStrategy;
        let name = "example.org";
        let address = Address::Dns(name.into());
        let hello = dpi::packet_test_hello(name);
        let mut tcp_outputs = Vec::new();
        for strategy in dpi::Strategy::ALL {
            diagnostic_roundtrip(ipv6, L3::Tcp, 443, &hello, |_, payload| {
                let output = dpi::transform_tcp(payload, name, strategy).unwrap();
                assert_ne!(output, payload);
                assert!(dpi::transform_tcp(payload, "wrong.example.org", strategy).is_none());
                tcp_outputs.push(output);
            });
        }
        assert_ne!(tcp_outputs[0], tcp_outputs[1]);
        assert_ne!(tcp_outputs[1], tcp_outputs[2]);
        assert_ne!(tcp_outputs[0], tcp_outputs[2]);
        for (version, protocol) in [
            (Version::V1, diagnostic::Protocol::QuicV1),
            (Version::V2, diagnostic::Protocol::QuicV2),
        ] {
            let initial = wire::test_initial(version.wire(), &dpi::packet_test_quic_hello(name));
            let column = Column::Udp(Some(UdpStrategy::Quic(version)), protocol);
            diagnostic_roundtrip(ipv6, L3::Udp, 443, &initial, |_, payload| {
                let output = udp_first(column, &address, payload).unwrap();
                assert!(output.len() > 1 || output[0].as_slice() != payload);
                let control = udp_first(Column::Udp(None, protocol), &address, payload).unwrap();
                assert_eq!(control, vec![payload.to_vec()]);
                let wrong = if version == Version::V1 {
                    diagnostic::Protocol::QuicV2
                } else {
                    diagnostic::Protocol::QuicV1
                };
                assert!(udp_first(Column::Udp(None, wrong), &address, payload).is_err());
            });
        }
        let mut request = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
        request.extend([1; 12]);
        let column = Column::Udp(
            Some(UdpStrategy::StunBinding(BindingStrategy::Fingerprint)),
            diagnostic::Protocol::Stun,
        );
        diagnostic_roundtrip(ipv6, L3::Udp, 3478, &request, |_, payload| {
            let output = udp_first(column, &address, payload).unwrap();
            assert_eq!(output.len(), 1);
            assert_eq!(output[0].len(), payload.len() + 8);
            assert_eq!(
                dpi::udp::plain_binding(&output[0]),
                dpi::udp::plain_binding(payload)
            );
            assert_eq!(
                udp_first(
                    Column::Udp(None, diagnostic::Protocol::Stun),
                    &address,
                    payload
                )
                .unwrap(),
                vec![payload.to_vec()]
            );
        });
    }

    #[test]
    fn all_six_strategies_require_exact_native_transport_and_no_preclaimed_receipt() {
        use crate::quic_core::wire::Version;
        use dpi::udp::BindingStrategy;
        let registry = registry();
        let columns = [
            Column::Tcp(Some(dpi::Strategy::Header)),
            Column::Tcp(Some(dpi::Strategy::Middle)),
            Column::Tcp(Some(dpi::Strategy::Balanced)),
            Column::Udp(
                Some(UdpStrategy::Quic(Version::V1)),
                diagnostic::Protocol::QuicV1,
            ),
            Column::Udp(
                Some(UdpStrategy::Quic(Version::V2)),
                diagnostic::Protocol::QuicV2,
            ),
            Column::Udp(
                Some(UdpStrategy::StunBinding(BindingStrategy::Fingerprint)),
                diagnostic::Protocol::Stun,
            ),
        ];
        for (i, column) in columns.into_iter().enumerate() {
            let transport = if matches!(column, Column::Tcp(_)) {
                Transport::Tcp
            } else {
                Transport::Udp
            };
            let tuple = key(
                &registry,
                SocketAddr::new(registry.capture.source4, 41000 + i as u16),
                SocketAddr::new("198.18.0.1".parse().unwrap(), column.port()),
                transport,
            );
            let reg = registry
                .reserve(
                    tuple,
                    "www.youtube.com",
                    Some(column),
                    Some(Arc::new(ComparisonGroup::default())),
                    Arc::new(AtomicBool::new(false)),
                    Instant::now() + CELL,
                )
                .unwrap();
            assert!(registry.claim(tuple, 1, Some("wrong.example.com")).is_err());
            let claimed = registry
                .claim(tuple, 1, Some("www.youtube.com"))
                .unwrap()
                .unwrap();
            assert!(claimed.delivered(tuple, 1).is_err());
            assert!(reg.0.receipt().is_none());
            drop(reg);
            assert!(!claimed.live());
        }
    }
}
