//! Native proxy-based Anti-DPI coordinator. All processing is on owned
//! TCP streams; no raw packets, drivers or platform-specific DPI modules.
pub(crate) mod diagnostic;
mod quic;
mod strategy;
mod tcp;
mod tls;
pub(crate) mod udp;

pub(super) fn complete_packet_hello(bytes: &[u8], expected: &str) -> bool {
    matches!(tls::inspect(bytes), tls::Flight::Complete { consumed, name, .. } if consumed == bytes.len() && name == expected)
}
pub(super) fn packet_quic_hello(message: &[u8], expected: &str) -> bool {
    tls::hello_metadata(message).is_some_and(|(name, h3)| h3 && name == expected)
}
#[cfg(test)]
pub(crate) fn packet_test_hello(name: &str) -> Vec<u8> {
    tls::fixture(name)
}
#[cfg(test)]
pub(crate) fn packet_test_quic_hello(name: &str) -> Vec<u8> {
    let mut record = tls::fixture(name);
    // Fixture has no session ID, one cipher and one compression method.
    // Append ALPN h3 and update the extension/handshake/record lengths.
    let extension_len = u16::from_be_bytes(record[50..52].try_into().unwrap());
    record.extend([0, 16, 0, 5, 0, 3, 2, b'h', b'3']);
    record[50..52].copy_from_slice(&(extension_len + 9).to_be_bytes());
    let body_len = (record.len() - 9) as u32;
    record[6..9].copy_from_slice(&body_len.to_be_bytes()[1..]);
    let record_len = (record.len() - 5) as u16;
    record[3..5].copy_from_slice(&record_len.to_be_bytes());
    assert!(packet_quic_hello(&record[5..], name));
    record[5..].to_vec()
}

use crate::net::probe::{self, ProbeScheduler};
use crate::{net::error::ClientError, network_scope};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
pub(crate) use strategy::Strategy;
use strategy::{Key, Lease, Verdict};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};

const ATTEMPT: Duration = Duration::from_secs(2);
const PROBE_WAVE: usize = 2;
const OPEN_BUDGET: Duration = Duration::from_secs(6);
const FIRST_FLIGHT: Duration = Duration::from_secs(5);

pub(crate) use super::policy_lease::stale_policy;
use super::policy_lease::{ConsentWitness, PolicyLease, PolicyState};

/// Profile-local, bounded strategy evidence. No state on disk or in logs.
/// Consent is local configuration, not a command in the server snapshot.
pub(crate) struct Engine {
    policy: Arc<PolicyState>,
    cache: Arc<strategy::Cache>,
    scheduler: Arc<ProbeScheduler>,
    #[cfg(windows)]
    standalone: bool,
}

/// Bounded, process-local evidence for one immutable local publication.
/// The shared cache still keys on the exact name/IP/port, digest and scope.
/// Never share it with a diagnostic job or another role. Existing positive,
/// negative and scoring TTLs apply; no disk grant or restart revival.
#[cfg(windows)]
pub(crate) struct StandaloneEvidence {
    cache: Arc<strategy::Cache>,
    scheduler: Arc<ProbeScheduler>,
}

#[cfg(windows)]
impl StandaloneEvidence {
    pub(crate) fn new() -> Self {
        Self {
            cache: Arc::new(strategy::Cache::default()),
            scheduler: Arc::new(ProbeScheduler::new(4)),
        }
    }
}

// Reachability and a local send are never sufficient. Once a response is
// seen, an ambiguous network error cannot authorize a different egress.
fn active_quic_evidence(
    observation: diagnostic::UdpObservation,
) -> Result<Option<udp::ProbeTiming>, ClientError> {
    use diagnostic::Failure;
    match observation.result {
        Ok(Some(200..=299))
            if observation.received && observation.transformed && observation.verified_tls =>
        {
            Ok(Some(udp::ProbeTiming {
                rtt: observation.rtt,
            }))
        }
        Err(Failure::Denied) => Err(stale_policy()),
        Err(Failure::Tls | Failure::Protocol) => Err(ClientError::Tls),
        Err(Failure::Timeout | Failure::Network | Failure::Unavailable) if observation.received => {
            Err(ClientError::Tls)
        }
        _ => Ok(None),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UdpProbe {
    Quic(crate::quic_core::wire::Version),
    Stun,
}

impl UdpProbe {
    fn index(self) -> usize {
        use crate::quic_core::wire::Version;
        match self {
            Self::Quic(Version::V1) => 3,
            Self::Quic(Version::V2) => 4,
            Self::Stun => 5,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpStrategy {
    Quic(crate::quic_core::wire::Version),
    StunBinding(udp::BindingStrategy),
}

/// A prepared first application datagram, not authorization or probe evidence.
/// Both variants contain a real transformation; Direct is not representable.
pub(crate) enum UdpFirstFlight {
    Quic(Vec<Vec<u8>>),
    StunFingerprint(Vec<u8>),
}

impl UdpStrategy {
    /// Shared applicability check for SmartTheia and standalone Proxy/TUN.
    /// Classification is only a hint; the original first datagram must itself
    /// admit the exact transformation. Callers still own policy and evidence.
    pub(crate) fn select(
        address: &crate::protocol::Address,
        port: u16,
        candidate: &udp::Candidate,
        first: &[u8],
        stun_enabled: bool,
    ) -> Option<Self> {
        use crate::{protocol::Address, quic_core::wire::Version};
        let Address::Dns(name) = address else {
            return None;
        };
        let (strategy, observed_name) = match candidate {
            udp::Candidate::QuicH3(sni) => (Self::Quic(Version::V1), sni),
            udp::Candidate::QuicV2H3(sni) => (Self::Quic(Version::V2), sni),
            udp::Candidate::StunBinding if stun_enabled => {
                (Self::StunBinding(udp::BindingStrategy::Fingerprint), name)
            }
            _ => return None,
        };
        if strategy.modify_port() != Some(port) {
            return None;
        }
        // QUIC transform compares the canonical SNI, not the caller's spelling.
        if matches!(strategy, Self::Quic(_))
            && super::domain_name(name).as_deref() != Ok(observed_name.as_str())
        {
            return None;
        }
        strategy.prepare_first(observed_name, first)?;
        Some(strategy)
    }

    pub(crate) fn modify_port(self) -> Option<u16> {
        match self {
            Self::Quic(_) => Some(443),
            Self::StunBinding(udp::BindingStrategy::Fingerprint) => Some(3478),
            Self::StunBinding(udp::BindingStrategy::Plain) => None,
        }
    }

    pub(crate) fn prepare_first(self, name: &str, first: &[u8]) -> Option<UdpFirstFlight> {
        match self {
            Self::Quic(version) => {
                transform_quic_initial(first, name, version).map(UdpFirstFlight::Quic)
            }
            Self::StunBinding(udp::BindingStrategy::Fingerprint) => {
                udp::modified_binding(first).map(UdpFirstFlight::StunFingerprint)
            }
            Self::StunBinding(udp::BindingStrategy::Plain) => None,
        }
    }

    pub(crate) fn id(self) -> &'static str {
        use crate::quic_core::wire::Version;
        match self {
            Self::Quic(Version::V1) => "quic_v1_initial_split",
            Self::Quic(Version::V2) => "quic_v2_initial_split",
            Self::StunBinding(udp::BindingStrategy::Fingerprint) => "stun_fingerprint",
            Self::StunBinding(udp::BindingStrategy::Plain) => "stun_plain",
        }
    }

    pub(crate) fn capability_summary() -> &'static str {
        super::UDP_MODIFY_CAPABILITIES
    }

    fn probe(self) -> UdpProbe {
        match self {
            Self::Quic(version) => UdpProbe::Quic(version),
            Self::StunBinding(_) => UdpProbe::Stun,
        }
    }
}

/// A real TLS first-flight modification and its original application length.
/// Only this module can construct the bytes/length pair. It is not consent,
/// peer identity, evidence or permission to write.
pub(crate) struct TcpFirstFlight {
    wire: Vec<u8>,
    original_len: usize,
}

impl TcpFirstFlight {
    pub(crate) fn prepare(first: &[u8], name: &str, strategy: Strategy) -> Option<Self> {
        let wire =
            tls::transform(first, name, strategy).filter(|bytes| bytes.as_slice() != first)?;
        Some(Self {
            wire,
            original_len: first.len(),
        })
    }

    pub(crate) fn wire(&self) -> &[u8] {
        &self.wire
    }
}

/// Validate the exact QUIC version and Initial shape before transformation.
/// A Direct control needs only the validated protocol, not a successful split.
pub(crate) fn quic_initial(first: &[u8], version: crate::quic_core::wire::Version) -> bool {
    crate::reality_quic_wire::long(first).is_some_and(|header| {
        header.version == version.wire() && header.kind == crate::reality_quic_wire::Kind::Initial
    })
}

pub(crate) fn transform_quic_initial(
    first: &[u8],
    name: &str,
    version: crate::quic_core::wire::Version,
) -> Option<Vec<Vec<u8>>> {
    if !quic_initial(first, version) {
        return None;
    }
    super::packet_modify::quic_initial_transform(first, name)
        .filter(|parts| !parts.is_empty() && (parts.len() != 1 || parts[0].as_slice() != first))
}

/// Read-only classification of a complete application Initial. Unlike
/// Observer::outgoing this does not update production traffic metrics.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn matches_quic_initial(
    first: &[u8],
    name: &str,
    version: crate::quic_core::wire::Version,
) -> bool {
    matches!(
        quic::Observer::default().observe(first),
        quic::Result::Hello { name: observed, version: actual, h3: true }
            if observed == name && actual == version.wire()
    )
}

pub(crate) struct VerifiedUdp {
    pub(crate) socket: tokio::net::UdpSocket,
    pub(crate) strategy: UdpStrategy,
    engine: Arc<Engine>,
    key: Key,
    lease: Lease,
    // Captured at probe admission, not when a result is consumed.
    consent: Option<ConsentWitness>,
    _admission: super::carrier_socket::Lease,
}
impl VerifiedUdp {
    pub(crate) fn check_policy(&self) -> Result<(), ClientError> {
        self.engine.check_key_policy(&self.key)
    }

    pub(crate) fn fallback_policy(&self) -> FallbackPolicy {
        FallbackPolicy {
            engine: self.engine.clone(),
            digest: self.key.policy,
            epoch: self.key.epoch,
            scope: self.consent.map(|_| (self.key.address, self.key.network)),
            consent: self.consent,
            tcp_evidence: None,
        }
    }

    pub(crate) fn admissible(&self) -> Result<bool, ClientError> {
        self.check_policy()?;
        Ok(self.consent_current()
            && network_scope::observe(self.key.address) == Some(self.key.network)
            && self
                .socket
                .local_addr()
                .is_ok_and(|local| self.key.network.matches_local(local))
            && self
                .engine
                .udp_current(&self.key, self.strategy.probe(), &self.lease))
    }
    fn consent_current(&self) -> bool {
        self.consent
            .is_some_and(|witness| witness.current(&self.engine.policy))
    }

    pub(crate) fn prepare_first(&self, first: &[u8]) -> Option<UdpFirstFlight> {
        self.strategy.prepare_first(&self.key.name, first)
    }

    pub(crate) fn quic_batch(&self, first: &[u8]) -> Option<Vec<Vec<u8>>> {
        let UdpFirstFlight::Quic(parts) = self.prepare_first(first)? else {
            return None;
        };
        Some(parts)
    }

    /// Once the real flow is selected, cache expiry is not a reason to
    /// change egress. The exact policy, consent and route remain mandatory.
    pub(crate) fn check_live(&self) -> Result<(), ClientError> {
        self.check_policy()?;
        if !self.consent_current()
            || !self.engine.key_live(&self.key)
            || self.socket.peer_addr().ok() != Some(self.key.address)
            || !self
                .socket
                .local_addr()
                .is_ok_and(|local| self.key.network.matches_local(local))
        {
            return Err(stale_policy());
        }
        Ok(())
    }

    pub(crate) async fn wait_revoked(&self) -> Result<(), ClientError> {
        Err(self.engine.policy.wait_revoked(|| self.check_live()).await)
    }

    pub(crate) fn failed(&self) {
        self.engine
            .fail_udp(&self.key, self.strategy.probe(), &self.lease);
    }

    #[cfg(test)]
    pub(crate) fn active_fixture(
        socket: tokio::net::UdpSocket,
        strategy: UdpStrategy,
        name: &str,
    ) -> (Self, super::flow::FlowLease) {
        let address = socket.peer_addr().unwrap();
        let network = (0..16)
            .find_map(|_| network_scope::observe(address))
            .unwrap();
        let engine = Arc::new(Engine::default());
        let policy = [1; 32];
        engine.authorize_policy(Some(super::client_state::LocalPolicy::fixture(policy)));
        engine.set_enabled(true);
        engine.set_stun_enabled(true);
        let key = Key {
            name: name.into(),
            address,
            policy,
            epoch: engine.policy_epoch(policy).unwrap(),
            network,
        };
        let lease = engine
            .remember_udp(key.clone(), strategy.probe(), true)
            .unwrap();
        let flow = super::flow::FlowTable::shared()
            .begin(
                engine.policy.clone(),
                super::flow::Protocol::Udp,
                crate::protocol::Address::Dns(name.into()),
                address.port(),
                policy,
                super::PacketAction::Modify,
            )
            .unwrap();
        (
            Self {
                socket,
                strategy,
                consent: engine
                    .policy
                    .consent(matches!(strategy, UdpStrategy::StunBinding(_))),
                engine,
                key,
                lease,
                _admission: Default::default(),
            },
            flow,
        )
    }

    #[cfg(test)]
    pub(crate) fn disabled_fixture(socket: tokio::net::UdpSocket) -> Self {
        let address = socket.peer_addr().unwrap();
        let engine = Arc::new(Engine::default());
        engine.authorize_policy(Some(super::client_state::LocalPolicy::fixture([1; 32])));
        Self {
            socket,
            strategy: UdpStrategy::Quic(crate::quic_core::wire::Version::V1),
            consent: None,
            lease: Lease::new(),
            _admission: Default::default(),
            engine,
            key: Key {
                name: "example.org".into(),
                address,
                policy: [1; 32],
                epoch: 1,
                network: network_scope::Scope::fixture(address, 0),
            },
        }
    }
}

#[cfg(test)]
async fn scoped_udp(
    address: SocketAddr,
    scope: network_scope::Scope,
) -> Option<(tokio::net::UdpSocket, super::carrier_socket::Lease)> {
    scoped_udp_checked(address, scope).await.ok().flatten()
}

async fn scoped_udp_checked(
    address: SocketAddr,
    scope: network_scope::Scope,
) -> Result<Option<(tokio::net::UdpSocket, super::carrier_socket::Lease)>, ClientError> {
    fn network_error(error: std::io::Error) -> Result<Option<()>, ClientError> {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            Err(stale_policy())
        } else {
            Ok(None)
        }
    }
    let (socket, admission) =
        match super::carrier_socket::dial_udp(scope.bind_address(), address, true, |local| {
            scope.matches_local(local)
        })
        .await
        {
            Ok(value) => value,
            Err(error) => {
                network_error(error.into_io())?;
                return Ok(None);
            }
        };
    if !socket
        .local_addr()
        .is_ok_and(|local| scope.matches_local(local))
    {
        return Err(stale_policy());
    }
    Ok(Some((socket, admission)))
}

impl Default for Engine {
    fn default() -> Self {
        Self::new(Arc::new(PolicyState::default()))
    }
}

impl Engine {
    pub(crate) fn new(policy: Arc<PolicyState>) -> Self {
        Self {
            policy,
            cache: Arc::new(strategy::Cache::default()),
            scheduler: Arc::new(ProbeScheduler::new(4)),
            #[cfg(windows)]
            standalone: false,
        }
    }

    #[cfg(windows)]
    pub(crate) fn new_standalone(policy: Arc<PolicyState>, evidence: &StandaloneEvidence) -> Self {
        Self {
            policy,
            standalone: true,
            cache: evidence.cache.clone(),
            scheduler: evidence.scheduler.clone(),
        }
    }
    #[cfg(windows)]
    pub(crate) fn new_standalone_tun(
        policy: Arc<PolicyState>,
        evidence: &StandaloneEvidence,
    ) -> Self {
        // The caller supplies the TUN-specific evidence namespace.
        Self::new_standalone(policy, evidence)
    }

    pub(crate) fn set_enabled(&self, enabled: bool) {
        self.policy.set_enabled(enabled);
    }
    pub(crate) fn set_stun_enabled(&self, enabled: bool) {
        self.policy.set_stun_enabled(enabled);
    }
    pub(crate) fn stun_enabled(&self) -> bool {
        self.policy.stun_enabled()
    }
    #[cfg(test)]
    pub(super) fn authorize_policy(&self, lease: Option<super::client_state::LocalPolicy>) {
        self.policy.authorize_policy(lease);
    }
    pub(crate) fn retired(&self) -> bool {
        self.policy.retired()
    }
    #[cfg(test)]
    pub(crate) fn retire(&self) {
        self.policy.retire();
    }
    pub(super) fn policy_epoch(&self, digest: [u8; 32]) -> Result<u64, ClientError> {
        self.policy.policy_epoch(digest)
    }

    fn check_key_policy(&self, key: &Key) -> Result<(), ClientError> {
        if self.policy_epoch(key.policy)? == key.epoch {
            Ok(())
        } else {
            Err(stale_policy())
        }
    }

    fn key_live(&self, key: &Key) -> bool {
        self.enabled()
            && self.check_key_policy(key).is_ok()
            && network_scope::observe(key.address) == Some(key.network)
    }

    pub(crate) fn enabled(&self) -> bool {
        self.policy.enabled()
    }

    fn udp_evidence(&self, key: &Key, probe: UdpProbe) -> Option<(bool, Lease)> {
        self.cache.udp_evidence(key, probe)
    }

    #[cfg(test)]
    fn cached_udp(&self, key: &Key, probe: UdpProbe) -> Option<bool> {
        self.udp_evidence(key, probe).map(|(good, _)| good)
    }

    fn udp_current(&self, key: &Key, probe: UdpProbe, lease: &Lease) -> bool {
        self.udp_evidence(key, probe)
            .is_some_and(|(good, current)| good && current.same(lease))
    }

    fn remember_udp(&self, key: Key, probe: UdpProbe, good: bool) -> Option<Lease> {
        if !self.key_live(&key) {
            return None;
        }
        self.cache.remember_udp(&key, probe, good)
    }

    fn fail_udp(&self, key: &Key, probe: UdpProbe, lease: &Lease) {
        if self.key_live(key) {
            self.cache.fail_udp(key, probe, lease);
        }
    }

    fn ranked_udp_keys(
        &self,
        name: &str,
        port: u16,
        ips: &[IpAddr],
        policy: [u8; 32],
        epoch: u64,
        probe: UdpProbe,
    ) -> Vec<Key> {
        let mut keys: Vec<_> = ips
            .iter()
            .take(2)
            .filter_map(|ip| {
                let address = SocketAddr::new(*ip, port);
                let network = network_scope::observe(address)?;
                Some(Key {
                    name: name.to_owned(),
                    address,
                    policy,
                    epoch,
                    network,
                })
            })
            .collect();
        keys.sort_by_key(|key| self.cache.udp_score(key, probe));
        keys
    }

    #[cfg(test)]
    pub(crate) async fn open_quic_udp(
        self: &Arc<Self>,
        name: &str,
        port: u16,
        ips: &[IpAddr],
        policy: [u8; 32],
    ) -> Option<VerifiedUdp> {
        self.open_quic_udp_version(name, port, ips, policy, crate::quic_core::wire::Version::V1)
            .await
    }

    // Native lab callers intentionally retain their fail-closed Option API.
    pub(crate) async fn open_quic_udp_version(
        self: &Arc<Self>,
        name: &str,
        port: u16,
        ips: &[IpAddr],
        policy: [u8; 32],
        version: crate::quic_core::wire::Version,
    ) -> Option<VerifiedUdp> {
        self.open_udp_checked(name, port, ips, policy, UdpStrategy::Quic(version))
            .await
            .ok()
            .flatten()
    }

    pub(crate) async fn open_stun_udp(
        self: &Arc<Self>,
        name: &str,
        port: u16,
        ips: &[IpAddr],
        policy: [u8; 32],
    ) -> Option<VerifiedUdp> {
        self.open_udp_checked(
            name,
            port,
            ips,
            policy,
            UdpStrategy::StunBinding(udp::BindingStrategy::Fingerprint),
        )
        .await
        .ok()
        .flatten()
    }

    // The test entrypoint uses the same active-probe path as production.
    #[cfg(test)]
    pub(crate) async fn open_proxy_udp_checked(
        self: &Arc<Self>,
        name: &str,
        port: u16,
        ips: &[IpAddr],
        policy: [u8; 32],
        strategy: UdpStrategy,
    ) -> Result<Option<VerifiedUdp>, ClientError> {
        let pin = self.policy.pin(policy)?;
        self.open_proxy_udp_pinned(name, port, ips, &pin, strategy)
            .await
    }

    pub(crate) async fn open_proxy_udp_pinned(
        self: &Arc<Self>,
        name: &str,
        port: u16,
        ips: &[IpAddr],
        pin: &PolicyLease,
        strategy: UdpStrategy,
    ) -> Result<Option<VerifiedUdp>, ClientError> {
        pin.check_owner(&self.policy)?;
        self.open_udp_pinned(name, port, ips, pin, strategy).await
    }

    /// Ok(None) is a safe pre-user-write fallback. Err is a protective
    /// refusal. QUIC positive evidence requires active transformation,
    /// verified TLS and an independent application exchange.
    pub(crate) async fn open_udp_checked(
        self: &Arc<Self>,
        name: &str,
        port: u16,
        ips: &[IpAddr],
        policy: [u8; 32],
        strategy: UdpStrategy,
    ) -> Result<Option<VerifiedUdp>, ClientError> {
        let pin = self.policy.pin(policy)?;
        self.open_udp_pinned(name, port, ips, &pin, strategy).await
    }

    #[cfg(windows)]
    pub(crate) async fn open_standalone_udp(
        self: &Arc<Self>,
        name: &str,
        port: u16,
        ips: &[IpAddr],
        pin: &PolicyLease,
        strategy: UdpStrategy,
    ) -> Result<Option<VerifiedUdp>, ClientError> {
        if !self.standalone {
            return Ok(None);
        }
        self.open_udp_pinned(name, port, ips, pin, strategy).await
    }

    async fn open_udp_pinned(
        self: &Arc<Self>,
        name: &str,
        port: u16,
        ips: &[IpAddr],
        pin: &PolicyLease,
        strategy: UdpStrategy,
    ) -> Result<Option<VerifiedUdp>, ClientError> {
        pin.check_owner(&self.policy)?;
        let policy = pin.digest();
        if strategy.modify_port() != Some(port) {
            return Ok(None);
        }
        let stun = matches!(strategy, UdpStrategy::StunBinding(_));
        let Some(consent) = self.policy.consent(stun) else {
            return Ok(None);
        };
        if ips.is_empty() {
            return Ok(None);
        }
        let consent_current = || consent.current(&self.policy);
        if ips.len() > 64
            || !ips
                .iter()
                .all(|ip| crate::net::address::allowed_destination(*ip, false))
        {
            return Err(ClientError::Open(crate::protocol::ErrorCode::PolicyDenied));
        }
        let name = super::domain_name(name).map_err(|_| ClientError::Protocol)?;
        let probe = strategy.probe();
        let deadline = tokio::time::Instant::now() + OPEN_BUDGET;
        let keys = self.ranked_udp_keys(&name, port, ips, policy, pin.epoch(), probe);
        let probe_key = |key: Key| {
            let name = &name;
            async move {
                let address = key.address;
                let live = || self.key_live(&key) && consent_current();
                // Contention before a probe is a safe budget fallback, not
                // a negative strategy result or an ambiguous handshake.
                let Some(_guard) = self
                    .scheduler
                    .lock((name, address, policy), Duration::from_millis(250))
                    .await
                else {
                    return Ok(None);
                };
                if !live() {
                    return Err(stale_policy());
                }
                let cached = self.udp_evidence(&key, probe);
                let lease = match cached {
                    Some((false, _)) => return Ok(None),
                    Some((true, lease)) if !stun => {
                        crate::traffic::dpi_cache_hit();
                        lease
                    }
                    _ => {
                        let Ok(_permit) = self.scheduler.try_acquire() else {
                            return Ok(None);
                        };
                        let ceiling = if stun {
                            Duration::from_millis(1200)
                        } else {
                            ATTEMPT
                        };
                        let budget = self.cache.udp_budget(&key, probe, ceiling);
                        if !probe::fits(deadline, budget, ATTEMPT) {
                            return Ok(None);
                        }
                        let started = std::time::Instant::now();
                        let result = match strategy {
                            UdpStrategy::Quic(version) => {
                                let Ok(Some(config)) =
                                    tokio::task::spawn_blocking(tls::native_config).await
                                else {
                                    return Ok(None);
                                };
                                if !live() {
                                    return Err(stale_policy());
                                }
                                // A shorter outer budget must not mask a
                                // received but unauthenticated QUIC handshake.
                                if !probe::fits(deadline, budget, ATTEMPT) {
                                    return Ok(None);
                                }
                                let observed = diagnostic::quic_https(
                                    name,
                                    address,
                                    key.network,
                                    version,
                                    true,
                                    &config,
                                    &live,
                                    (tokio::time::Instant::now() + budget).min(deadline),
                                )
                                .await;
                                active_quic_evidence(observed)?
                            }
                            UdpStrategy::StunBinding(binding) => {
                                let Some((socket, _admission)) =
                                    scoped_udp_checked(address, key.network).await?
                                else {
                                    return Ok(None);
                                };
                                if !live() {
                                    return Err(stale_policy());
                                }
                                match timeout(
                                    budget,
                                    udp::probe_stun_checked(&socket, binding, &live),
                                )
                                .await
                                {
                                    Ok(result) => result?,
                                    Err(_) => None,
                                }
                            }
                        };
                        if !live() {
                            return Err(stale_policy());
                        }
                        let good = result.is_some();
                        self.cache.observe_udp(
                            &key,
                            probe,
                            good,
                            started.elapsed(),
                            result.and_then(|sample| sample.rtt),
                        );
                        if stun {
                            crate::traffic::udp_stun_probe(good);
                        } else {
                            crate::traffic::dpi_probe(good);
                        }
                        let Some(lease) = self.remember_udp(key.clone(), probe, good) else {
                            return Err(stale_policy());
                        };
                        if !good {
                            return Ok(None);
                        }
                        lease
                    }
                };
                if !live() {
                    return Err(stale_policy());
                }
                if !self.udp_current(&key, probe, &lease) {
                    return Ok(None);
                }
                let Some((socket, admission)) = scoped_udp_checked(address, key.network).await?
                else {
                    return Ok(None);
                };
                if !live() {
                    return Err(stale_policy());
                }
                if self.udp_current(&key, probe, &lease) {
                    return Ok(Some(VerifiedUdp {
                        socket,
                        strategy,
                        lease,
                        _admission: admission,
                        engine: self.clone(),
                        key,
                        consent: Some(consent),
                    }));
                }
                Ok(None)
            }
        };
        let result = timeout(OPEN_BUDGET, async {
            let mut keys = keys.into_iter();
            let Some(first) = keys.next() else {
                return Ok(None);
            };
            let second = keys.next();
            let (left, right) = tokio::join!(probe_key(first), async {
                match second {
                    Some(key) => probe_key(key).await,
                    None => Ok(None),
                }
            });
            // Never use a positive peer to mask an identity or policy error
            // from the other completed probe. Both share the global cap.
            let left = left?;
            let right = right?;
            Ok(left.or(right))
        })
        .await;
        pin.check()?;
        if !consent_current() {
            return Err(stale_policy());
        }
        // An unknown outcome of an in-progress probe is not a fallback.
        result.unwrap_or_else(|_| Err(ClientError::Timeout))
    }

    #[cfg(test)]
    async fn open(
        self: &Arc<Self>,
        name: &str,
        port: u16,
        ips: &[IpAddr],
        policy: [u8; 32],
    ) -> Option<Tunnel> {
        self.open_checked(name, port, ips, policy)
            .await
            .ok()
            .flatten()
    }

    pub(crate) async fn open_checked(
        self: &Arc<Self>,
        name: &str,
        port: u16,
        ips: &[IpAddr],
        policy: [u8; 32],
    ) -> Result<Option<Tunnel>, ClientError> {
        let pin = self.policy.pin(policy)?;
        self.open_checked_pinned(name, port, ips, &pin).await
    }

    /// Explicit, bounded diagnostic only. No strategy cache publication or policy override.
    pub(crate) async fn diagnostic_tcp_strategies(
        &self,
        name: &str,
        ips: &[IpAddr],
        pin: &PolicyLease,
    ) -> Result<Vec<(String, crate::net::error::ProbeVerdict, u128)>, ClientError> {
        pin.check_owner(&self.policy)?;
        let Some(consent) = self.policy.consent(false) else {
            return Ok(Vec::new());
        };
        if ips.is_empty() {
            return Ok(Vec::new());
        }
        if ips.len() > 64
            || !ips
                .iter()
                .all(|ip| crate::net::address::allowed_destination(*ip, false))
        {
            return Err(ClientError::Open(crate::protocol::ErrorCode::PolicyDenied));
        }
        // Bounded one candidate of each available address family.
        let mut selected = Vec::new();
        if let Some(ip) = ips.iter().find(|ip| ip.is_ipv4()) {
            selected.push(*ip);
        }
        if let Some(ip) = ips.iter().find(|ip| ip.is_ipv6()) {
            selected.push(*ip);
        }
        let mut results = Vec::new();
        for ip in selected {
            let address = SocketAddr::new(ip, 443);
            let Some(network) = network_scope::observe(address) else {
                continue;
            };
            let name = super::domain_name(name).map_err(|_| ClientError::Protocol)?;
            let key = Key {
                name: name.clone(),
                address,
                policy: pin.digest(),
                epoch: pin.epoch(),
                network,
            };
            let Some(_guard) = self
                .scheduler
                .lock(
                    (&key.name, address, pin.digest()),
                    Duration::from_millis(250),
                )
                .await
            else {
                continue;
            };
            let Ok(Some(config)) = tokio::task::spawn_blocking(tls::native_config).await else {
                return Ok(Vec::new());
            };
            for strategy in Strategy::ALL {
                if !self.key_live(&key) || !consent.current(&self.policy) {
                    return Err(stale_policy());
                }
                if matches!(self.cache.evidence(&key), Some((Verdict::Denied, _))) {
                    return Err(stale_policy());
                }
                let Ok(_permit) = self.scheduler.try_acquire() else {
                    break;
                };
                let started = std::time::Instant::now();
                let mut rtt = None;
                let verdict = tls::probe_measured(
                    &name,
                    address,
                    Some(network),
                    strategy,
                    config.clone(),
                    ATTEMPT,
                    || self.key_live(&key) && consent.current(&self.policy),
                    &mut rtt,
                )
                .await;
                pin.check()?;
                if !self.key_live(&key) || !consent.current(&self.policy) {
                    return Err(stale_policy());
                }
                use tls::ProbeVerdict::*;
                match verdict {
                    IdentityRejected => return Err(ClientError::Tls),
                    Denied => return Err(stale_policy()),
                    Verified | StrategyFailed | Unavailable => {}
                }
                results.push((
                    format!(
                        "{strategy:?} {}",
                        if ip.is_ipv4() { "IPv4" } else { "IPv6" }
                    ),
                    verdict,
                    started.elapsed().as_millis(),
                ));
            }
        }
        pin.check()?;
        if !consent.current(&self.policy) {
            return Err(stale_policy());
        }
        Ok(results)
    }

    pub(crate) async fn open_checked_pinned(
        self: &Arc<Self>,
        name: &str,
        port: u16,
        ips: &[IpAddr],
        pin: &PolicyLease,
    ) -> Result<Option<Tunnel>, ClientError> {
        pin.check_owner(&self.policy)?;
        let policy = pin.digest();
        let Some(consent) = self.policy.consent(false) else {
            return Ok(None);
        };
        if !matches!(port, 443 | 8443) || ips.is_empty() {
            return Ok(None);
        }
        if ips.len() > 64
            || !ips
                .iter()
                .all(|ip| crate::net::address::allowed_destination(*ip, false))
        {
            return Err(ClientError::Open(crate::protocol::ErrorCode::PolicyDenied));
        }
        let epoch = pin.epoch();
        let name = super::domain_name(name).map_err(|_| ClientError::Protocol)?;
        let deadline = tokio::time::Instant::now() + OPEN_BUDGET;
        let live = |key: &Key| self.key_live(key) && consent.current(&self.policy);
        let result = timeout(OPEN_BUDGET, async {
            for ip in ips.iter().take(2) {
                let address = SocketAddr::new(*ip, port);
                let Some(network) = network_scope::observe(address) else {
                    continue;
                };
                let key = Key {
                    name: name.clone(),
                    address,
                    policy,
                    epoch,
                    network,
                };
                let Some(guard) = self
                    .scheduler
                    .lock((&key.name, address, policy), Duration::from_millis(250))
                    .await
                else {
                    return Ok(None);
                };
                if !live(&key) {
                    return Err(stale_policy());
                }
                let (strategy, lease) = match self.cache.evidence(&key) {
                    Some((Verdict::Verified(strategy), lease)) => {
                        crate::traffic::dpi_cache_hit();
                        (strategy, lease)
                    }
                    Some((Verdict::Unavailable, _)) => continue,
                    Some((Verdict::Denied, _)) => return Err(stale_policy()),
                    previous => {
                        let Ok(Some(config)) =
                            tokio::task::spawn_blocking(tls::native_config).await
                        else {
                            return Ok(None);
                        };
                        let mut verified = None;
                        let mut attempted = 0;
                        let mut order = self.cache.ranked(&key);
                        if let Some((
                            Verdict::Avoid {
                                strategy: failed, ..
                            },
                            _,
                        )) = previous
                        {
                            order.sort_by_key(|strategy| *strategy == failed);
                        }
                        // Parallel bounded waves. Collect both completed
                        // outcomes before selection so a protective refusal
                        // cannot be hidden behind a faster positive probe.
                        for wave in order.chunks(PROBE_WAVE) {
                            if !live(&key) {
                                return Err(stale_policy());
                            }
                            let probe = |strategy: Strategy| {
                                let key = &key;
                                let name = &name;
                                let config = config.clone();
                                async move {
                                    let budget = self.cache.tcp_budget(key, strategy, ATTEMPT);
                                    if !probe::fits(deadline, budget, ATTEMPT) {
                                        return None;
                                    }
                                    let _permit = self.scheduler.try_acquire().ok()?;
                                    let started = std::time::Instant::now();
                                    let mut rtt = None;
                                    let verdict = tls::probe_measured(
                                        name,
                                        address,
                                        Some(network),
                                        strategy,
                                        config,
                                        budget,
                                        || live(key),
                                        &mut rtt,
                                    )
                                    .await;
                                    Some((strategy, verdict, started.elapsed(), rtt))
                                }
                            };
                            let (first, second) = tokio::join!(probe(wave[0]), async {
                                match wave.get(1) {
                                    Some(&strategy) => probe(strategy).await,
                                    None => None,
                                }
                            });
                            if !live(&key) {
                                return Err(stale_policy());
                            }
                            use tls::ProbeVerdict::*;
                            let outcomes = [first, second];
                            for (_, verdict, _, _) in outcomes.iter().flatten() {
                                use crate::net::error::FailureClass;
                                match verdict.failure() {
                                    Some(FailureClass::IdentityRejected) => {
                                        return Err(ClientError::Tls)
                                    }
                                    Some(FailureClass::PolicyDenied) => return Err(stale_policy()),
                                    _ => {}
                                }
                            }
                            let mut best = None;
                            for (strategy, verdict, elapsed, rtt) in outcomes.into_iter().flatten()
                            {
                                if matches!(verdict, Verified | StrategyFailed) {
                                    let good = verdict == Verified;
                                    attempted += 1;
                                    self.cache.observe(&key, strategy, good, elapsed, rtt);
                                    crate::traffic::dpi_probe(good);
                                    if good && best.is_none_or(|(_, prior)| elapsed < prior) {
                                        best = Some((strategy, elapsed));
                                    }
                                }
                            }
                            if let Some((strategy, _)) = best {
                                verified = Some(strategy);
                                break;
                            }
                        }
                        if !live(&key) {
                            return Err(stale_policy());
                        }
                        let Some(strategy) = verified else {
                            if attempted == order.len() {
                                let _ = self.cache.remember(&key, Verdict::Unavailable);
                            }
                            continue;
                        };
                        let Some(lease) = self.cache.remember(&key, Verdict::Verified(strategy))
                        else {
                            return Err(stale_policy());
                        };
                        (strategy, lease)
                    }
                };
                drop(guard);
                if !live(&key) {
                    return Err(stale_policy());
                }
                if self.cache.denied_tcp(&key) {
                    return Err(stale_policy());
                }
                if !self.cache.current(&key, strategy, &lease) {
                    continue;
                }
                match timeout(ATTEMPT, tcp::connect(address)).await {
                    Ok(Ok((target, admission))) => {
                        if !live(&key)
                            || !target
                                .local_addr()
                                .is_ok_and(|local| network.matches_local(local))
                        {
                            return Err(stale_policy());
                        }
                        if self.cache.current(&key, strategy, &lease) {
                            return Ok(Some(Tunnel {
                                target,
                                _admission: admission,
                                strategy,
                                lease,
                                engine: self.clone(),
                                key,
                                consent: Some(consent),
                            }));
                        }
                    }
                    Ok(Err(error)) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                        return Err(ClientError::Open(crate::protocol::ErrorCode::PolicyDenied));
                    }
                    _ => {}
                }
                if !live(&key) {
                    return Err(stale_policy());
                }
            }
            Ok(None)
        })
        .await;
        pin.check()?;
        if !consent.current(&self.policy) {
            return Err(stale_policy());
        }
        result.unwrap_or(Ok(None))
    }

    pub(crate) fn due_tcp_refresh(&self) -> Option<RefreshTarget> {
        let consent = self.policy.consent(false)?;
        if self.retired() {
            return None;
        }
        let (key, strategy, lease) = self.cache.due_tcp()?;
        (self.key_live(&key) && consent.current(&self.policy)).then_some(RefreshTarget {
            key,
            strategy,
            lease,
            consent,
        })
    }

    /// Caller must freshly resolve protected DNS and classify all pins
    /// against the current snapshot before invoking this background probe.
    pub(crate) fn invalidate_refresh(&self, target: RefreshTarget) {
        if self.key_live(&target.key) && target.consent.current(&self.policy) {
            self.cache.deny_tcp(&target.key, &target.lease);
        }
    }

    pub(crate) async fn refresh_tcp(&self, target: RefreshTarget) {
        let RefreshTarget {
            key,
            strategy,
            lease,
            consent,
        } = target;
        let live = || self.key_live(&key) && consent.current(&self.policy);
        if !live() {
            return;
        }
        let Some(_guard) = self
            .scheduler
            .try_lock((&key.name, key.address, key.policy))
        else {
            return;
        };
        let Ok(_permit) = self.scheduler.try_acquire() else {
            return;
        };
        if !live() || !self.cache.current(&key, strategy, &lease) {
            return;
        }
        let Ok(Some(config)) = tokio::task::spawn_blocking(tls::native_config).await else {
            return;
        };
        let budget = self.cache.tcp_budget(&key, strategy, ATTEMPT);
        let started = std::time::Instant::now();
        let mut rtt = None;
        let verdict = tls::probe_measured(
            &key.name,
            key.address,
            Some(key.network),
            strategy,
            config,
            budget,
            || live() && self.cache.current(&key, strategy, &lease),
            &mut rtt,
        )
        .await;
        if !live() || !self.cache.current(&key, strategy, &lease) {
            return;
        }
        match verdict {
            tls::ProbeVerdict::Verified => {
                if self.cache.renew_tcp(&key, strategy, &lease) {
                    self.cache
                        .observe(&key, strategy, true, started.elapsed(), rtt);
                    crate::traffic::dpi_probe(true);
                }
            }
            tls::ProbeVerdict::StrategyFailed => {
                self.cache.failed(&key, strategy, &lease);
                crate::traffic::dpi_probe(false);
            }
            // Never convert a protective refusal to a cached fallback.
            // Expire the original evidence, forcing fresh foreground validation.
            tls::ProbeVerdict::IdentityRejected | tls::ProbeVerdict::Denied => {
                self.cache.deny_tcp(&key, &lease)
            }
            tls::ProbeVerdict::Unavailable => {}
        }
    }
}

pub(crate) struct RefreshTarget {
    key: Key,
    strategy: Strategy,
    lease: Lease,
    consent: ConsentWitness,
}
impl RefreshTarget {
    pub(crate) fn name(&self) -> &str {
        &self.key.name
    }
    pub(crate) fn address(&self) -> SocketAddr {
        self.key.address
    }
    pub(crate) fn digest(&self) -> [u8; 32] {
        self.key.policy
    }
}

pub(crate) struct Tunnel {
    target: TcpStream,
    _admission: super::carrier_socket::Lease,
    strategy: Strategy,
    lease: Lease,
    engine: Arc<Engine>,
    key: Key,
    consent: Option<ConsentWitness>,
}

/// Fallback is legal only before the first write to the selected origin.
/// The prefix belongs exclusively to the application and is sent once.
pub(crate) enum RelayOutcome<T = TcpStream> {
    Finished,
    Fallback { client: T, prefix: Vec<u8> },
}

impl<T> RelayOutcome<T> {
    // Local-only callers cannot acquire the uncommitted prefix for another
    // egress. Dropping this outcome closes the application stream.
    pub(crate) fn require_local(self) -> Result<(), ClientError> {
        match self {
            Self::Finished => Ok(()),
            Self::Fallback { .. } => {
                Err(ClientError::Open(crate::protocol::ErrorCode::PolicyDenied))
            }
        }
    }
}

pub(crate) struct FallbackPolicy {
    engine: Arc<Engine>,
    digest: [u8; 32],
    epoch: u64,
    scope: Option<(SocketAddr, network_scope::Scope)>,
    consent: Option<ConsentWitness>,
    tcp_evidence: Option<Key>,
}
impl FallbackPolicy {
    pub(crate) fn digest(&self) -> [u8; 32] {
        self.digest
    }

    pub(crate) fn check(&self) -> Result<(), ClientError> {
        if self.engine.policy_epoch(self.digest)? != self.epoch {
            return Err(stale_policy());
        }
        if self
            .consent
            .is_some_and(|witness| !witness.current(&self.engine.policy))
        {
            return Err(stale_policy());
        }
        if self
            .tcp_evidence
            .as_ref()
            .is_some_and(|key| self.engine.cache.denied_tcp(key))
        {
            return Err(stale_policy());
        }
        if self.scope.is_some_and(|(address, scope)| {
            !self.engine.enabled() || network_scope::observe(address) != Some(scope)
        }) {
            return Err(stale_policy());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn revoke_fixture(&self) {
        self.engine.authorize_policy(None);
    }
}

/// Consume only the bounded initial flight. The name is a probe hint,
/// never authenticated domain evidence. Preserve partial bytes on timeout.
pub(crate) async fn read_tcp_hint(
    client: &mut (impl AsyncRead + Unpin),
) -> Result<(Vec<u8>, Option<String>), ClientError> {
    let mut prefix = Vec::new();
    let ready = match timeout(FIRST_FLIGHT, tcp::read_hello(client, &mut prefix)).await {
        Ok(Ok(ready)) => ready,
        Ok(Err(error)) => return Err(error),
        Err(_) => false,
    };
    let name = if ready {
        match tls::inspect(&prefix) {
            tls::Flight::Complete { name, .. } => Some(name),
            _ => None,
        }
    } else {
        None
    };
    Ok((prefix, name))
}

/// Shared first modified flight. The caller must commit its exact flow
/// action before calling. The emission hook records only a complete write,
/// never a response or successful application exchange.
async fn modified_first_flight(
    origin: &mut TcpStream,
    wire: &[u8],
    check: &(dyn Fn() -> Result<(), ClientError> + Sync),
    emitted: &(dyn Fn() -> Result<(), ClientError> + Sync),
) -> Result<tcp::ServerFlight, ClientError> {
    timeout(FIRST_FLIGHT, async {
        tcp::write_checked(origin, wire, check).await?;
        check()?;
        emitted()?;
        tcp::read_server_hello(origin).await
    })
    .await
    .map_err(|_| ClientError::Timeout)?
}

struct TcpProductionEvidence<'a> {
    engine: &'a Engine,
    key: &'a Key,
    strategy: Strategy,
    lease: &'a Lease,
}

/// One committed TCP Modify relay. Both callers use the same bounded
/// first-flight exchange, genuine alert/ServerHello forwarding, flow
/// commitment, half-close, watchdog and post-handshake I/O. Only production
/// can touch production evidence and counters.
#[allow(clippy::too_many_arguments)]
async fn relay_modified_stream<T: AsyncRead + AsyncWrite + Unpin>(
    mut client: T,
    mut origin: TcpStream,
    prepared: TcpFirstFlight,
    flow: Option<&super::flow::FlowLease>,
    check: &(dyn Fn() -> Result<(), ClientError> + Sync),
    emitted: &(dyn Fn() -> Result<(), ClientError> + Sync),
    production: Option<TcpProductionEvidence<'_>>,
) -> Result<(), ClientError> {
    check()?;
    if let Some(flow) = flow {
        flow.commit(super::PacketAction::Modify)?;
    }
    // From the first attempted payload write, any failure is terminal.
    let started = std::time::Instant::now();
    let result = modified_first_flight(&mut origin, prepared.wire(), check, emitted).await;
    check()?;
    let response = match result {
        Ok(tcp::ServerFlight::Hello(response)) => response,
        Ok(tcp::ServerFlight::Alert(alert)) => {
            if let Some(e) = &production {
                e.engine.cache.failed(e.key, e.strategy, e.lease);
                crate::traffic::dpi_first_failure();
                crate::traffic::dpi_tls_alert();
            }
            check()?;
            timeout(FIRST_FLIGHT, tcp::write_checked(&mut client, &alert, check))
                .await
                .map_err(|_| ClientError::Timeout)??;
            return Err(ClientError::Tls);
        }
        Err(error) => {
            if let Some(e) = &production {
                e.engine.cache.failed(e.key, e.strategy, e.lease);
                crate::traffic::dpi_first_failure();
                if matches!(error, ClientError::Timeout) {
                    crate::traffic::dpi_timeout();
                }
            }
            return Err(error);
        }
    };
    check()?;
    timeout(
        FIRST_FLIGHT,
        tcp::write_checked(&mut client, &response, check),
    )
    .await
    .map_err(|_| ClientError::Timeout)??;
    let hello_elapsed = started.elapsed();
    if let Some(e) = &production {
        if flow.is_some() {
            e.engine.cache.touch_tcp(e.key, e.lease);
        }
        crate::traffic::dpi_first_response();
    }
    let (result, exchanged, peer_failure) = super::client_state::relay_direct_after_first(
        client,
        origin,
        prepared.original_len,
        response.len(),
        flow,
        check,
        production.is_some(),
    )
    .await;
    if let Some(e) = &production {
        // A ServerHello alone is not application success.
        if peer_failure && check().is_ok() {
            e.engine.cache.failed(e.key, e.strategy, e.lease);
            crate::traffic::dpi_post_hello_failure();
        } else if exchanged && result.is_ok() && check().is_ok() {
            e.engine
                .cache
                .succeeded(e.key, e.strategy, e.lease, hello_elapsed);
        }
    }
    result
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) async fn relay_diagnostic_modify<T: AsyncRead + AsyncWrite + Unpin>(
    client: T,
    origin: TcpStream,
    prepared: TcpFirstFlight,
    flow: &super::flow::FlowLease,
    check: &(dyn Fn() -> Result<(), ClientError> + Sync),
    emitted: &(dyn Fn() -> Result<(), ClientError> + Sync),
) -> Result<(), ClientError> {
    relay_modified_stream(client, origin, prepared, Some(flow), check, emitted, None).await
}

impl Tunnel {
    #[cfg(windows)]
    pub(crate) fn prepared_strategy(&self) -> Strategy {
        self.strategy
    }
    pub(crate) fn diagnostic_strategy(&self) -> &'static str {
        match self.strategy {
            Strategy::Header => "Header",
            Strategy::Middle => "Middle",
            Strategy::Balanced => "Balanced",
        }
    }

    pub(crate) fn fallback_policy(&self) -> FallbackPolicy {
        FallbackPolicy {
            engine: self.engine.clone(),
            digest: self.key.policy,
            epoch: self.key.epoch,
            scope: self.consent.map(|_| (self.key.address, self.key.network)),
            consent: self.consent,
            tcp_evidence: Some(self.key.clone()),
        }
    }

    pub(crate) async fn relay_guarded<T: AsyncRead + AsyncWrite + Unpin>(
        self,
        mut client: T,
        flow: Option<&super::flow::FlowLease>,
    ) -> Result<RelayOutcome<T>, ClientError> {
        let (prefix, _) = read_tcp_hint(&mut client).await?;
        Box::pin(self.relay_prefix(client, prefix, flow)).await
    }

    /// The standalone API has no carrier or recoverable prefix result.
    #[cfg(windows)]
    pub(crate) async fn relay_local<T: AsyncRead + AsyncWrite + Unpin>(
        self,
        client: T,
        flow: &super::flow::FlowLease,
    ) -> Result<(), ClientError> {
        self.relay_guarded(client, Some(flow))
            .await?
            .require_local()
    }

    #[cfg(any(
        target_os = "linux",
        all(target_os = "windows", target_arch = "x86_64")
    ))]
    pub(crate) fn matches_native_target(
        &self,
        key: super::packet::FlowKey,
        source: IpAddr,
    ) -> bool {
        self.target.peer_addr().ok() == Some(key.destination)
            && self.target.local_addr().is_ok_and(|a| a.ip() == source)
    }

    pub(crate) async fn relay_prefix<T: AsyncRead + AsyncWrite + Unpin>(
        self,
        client: T,
        prefix: Vec<u8>,
        flow: Option<&super::flow::FlowLease>,
    ) -> Result<RelayOutcome<T>, ClientError> {
        // A superseded/expired policy is not permission for VPS fallback.
        self.engine.check_key_policy(&self.key)?;
        if self
            .consent
            .is_some_and(|witness| !witness.current(&self.engine.policy))
            || (flow.is_some() && !self.engine.key_live(&self.key))
        {
            return Err(stale_policy());
        }
        if self.engine.cache.denied_tcp(&self.key) {
            return Err(stale_policy());
        }
        let Some(prepared) = TcpFirstFlight::prepare(&prefix, &self.key.name, self.strategy) else {
            // Unsupported protocol, ECH, SNI mismatch, partial input or
            // timeout: no origin application bytes have left this process.
            return Ok(RelayOutcome::Fallback { client, prefix });
        };
        let engine = &self.engine;
        let key = &self.key;
        let check_scope = || {
            if engine.key_live(key)
                && self
                    .consent
                    .is_none_or(|witness| witness.current(&engine.policy))
            {
                if let Some(flow) = flow {
                    flow.check_live(super::PacketAction::Modify)?;
                }
                Ok(())
            } else {
                Err(stale_policy())
            }
        };
        check_scope()?;
        if !self
            .target
            .local_addr()
            .is_ok_and(|local| self.key.network.matches_local(local))
        {
            return Err(stale_policy());
        }
        if self.engine.cache.denied_tcp(&self.key) {
            return Err(stale_policy());
        }
        if !self
            .engine
            .cache
            .current(&self.key, self.strategy, &self.lease)
        {
            return Ok(RelayOutcome::Fallback { client, prefix });
        }
        self.engine.check_key_policy(&self.key)?;
        let evidence = TcpProductionEvidence {
            engine,
            key,
            strategy: self.strategy,
            lease: &self.lease,
        };
        relay_modified_stream(
            client,
            self.target,
            prepared,
            flow,
            &check_scope,
            &|| Ok(()),
            Some(evidence),
        )
        .await?;
        Ok(RelayOutcome::Finished)
    }

    #[cfg(test)]
    pub(crate) fn fixture_with_digest(target: TcpStream, name: &str, digest: [u8; 32]) -> Self {
        let address = target.peer_addr().unwrap();
        let engine = Arc::new(Engine::default());
        engine.authorize_policy(Some(super::client_state::LocalPolicy::fixture(digest)));
        Self {
            target,
            _admission: Default::default(),
            strategy: Strategy::Header,
            lease: Lease::new(),
            engine,
            consent: None,
            key: Key {
                name: name.into(),
                address,
                policy: digest,
                epoch: 1,
                network: network_scope::Scope::fixture(address, 0),
            },
        }
    }
}

#[cfg(test)]
mod native_admission_tests {
    use super::*;
    use crate::routing::carrier_socket::{self, Registrar};
    use std::io;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpSocket, UdpSocket},
    };

    struct Refuse;
    impl Registrar for Refuse {
        fn tcp(&self, _: &TcpSocket, _: SocketAddr) -> io::Result<carrier_socket::Lease> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
        fn udp(&self, _: &UdpSocket, _: SocketAddr) -> io::Result<carrier_socket::Lease> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
        fn retire(&self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn committed_modify_core_reports_emission_and_forwards_real_alert_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (connected, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let origin = connected.unwrap();
        let (mut peer, _) = accepted.unwrap();
        let (client, mut app) = tokio::io::duplex(128);
        // A fixed synthetic wire fixture independently exercises the committed
        // relay boundary, rather than deriving expected bytes from preparation.
        let wire = b"exact transformed bytes".to_vec();
        let emitted = AtomicUsize::new(0);
        let record = [21, 3, 3, 0, 2, 2, 40];
        let mark = || {
            emitted.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        let relay = relay_modified_stream(
            client,
            origin,
            TcpFirstFlight {
                original_len: wire.len(),
                wire: wire.clone(),
            },
            None,
            &|| Ok(()),
            &mark,
            None,
        );
        let endpoint = async {
            let mut observed = vec![0; wire.len()];
            peer.read_exact(&mut observed).await.unwrap();
            assert_eq!(observed, wire);
            peer.write_all(&record).await.unwrap();
            let mut response = [0; 7];
            app.read_exact(&mut response).await.unwrap();
            assert_eq!(response, record);
            let mut rest = Vec::new();
            peer.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
        };
        let (result, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(relay, endpoint)
        })
        .await
        .unwrap();
        assert!(matches!(result, Err(ClientError::Tls)));
        assert_eq!(emitted.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn native_probe_cannot_dial_without_admission() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        carrier_socket::scope(Some(Arc::new(Refuse)), async {
            assert!(tcp::connect(target).await.is_err());
            if let Some(scope) = network_scope::observe(target) {
                assert!(scoped_udp(target, scope).await.is_none());
            }
        })
        .await;
        assert!(timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err());
    }

    #[cfg(any(
        target_os = "linux",
        all(target_os = "windows", target_arch = "x86_64")
    ))]
    #[tokio::test]
    async fn native_udp_socket_retains_exact_preconnect_lease() {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
        struct Count(Arc<AtomicUsize>);
        impl Drop for Count {
            fn drop(&mut self) {
                self.0.fetch_sub(1, AtomicOrdering::SeqCst);
            }
        }
        struct Admit {
            count: Arc<AtomicUsize>,
            peer: SocketAddr,
        }
        impl Registrar for Admit {
            fn tcp(&self, _: &TcpSocket, _: SocketAddr) -> io::Result<carrier_socket::Lease> {
                Err(io::ErrorKind::PermissionDenied.into())
            }
            fn udp(
                &self,
                socket: &UdpSocket,
                peer: SocketAddr,
            ) -> io::Result<carrier_socket::Lease> {
                assert_eq!(peer, self.peer);
                assert!(socket.peer_addr().is_err());
                assert_eq!(socket.local_addr().unwrap().ip(), peer.ip());
                assert_ne!(socket.local_addr().unwrap().port(), 0);
                self.count.fetch_add(1, AtomicOrdering::SeqCst);
                Ok(carrier_socket::Lease::retain(Count(self.count.clone())))
            }
            fn retire(&self) -> io::Result<()> {
                Ok(())
            }
        }
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = receiver.local_addr().unwrap();
        let network = network_scope::Scope::fixture(peer, 0);
        let count = Arc::new(AtomicUsize::new(0));
        let owner = Arc::new(Admit {
            count: count.clone(),
            peer,
        });
        let (socket, lease) = carrier_socket::scope(Some(owner), scoped_udp(peer, network))
            .await
            .unwrap();
        assert_eq!(socket.peer_addr().unwrap(), peer);
        assert_eq!(count.load(AtomicOrdering::SeqCst), 1);
        drop(socket);
        drop(lease);
        assert_eq!(count.load(AtomicOrdering::SeqCst), 0);
    }

    #[tokio::test]
    async fn native_tcp_hint_preserves_exact_consumed_prefix() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (sender, receiver) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut sender = sender.unwrap();
        let (mut receiver, _) = receiver.unwrap();
        let hello = tls::fixture("example.org");
        sender.write_all(&hello).await.unwrap();
        sender.write_all(b"following bytes").await.unwrap();
        let (prefix, name) = read_tcp_hint(&mut receiver).await.unwrap();
        assert_eq!(prefix, hello);
        assert_eq!(name.as_deref(), Some("example.org"));
        let mut following = [0; 15];
        receiver.read_exact(&mut following).await.unwrap();
        assert_eq!(&following, b"following bytes");
    }
}

#[cfg(test)]
pub(crate) fn test_hello() -> Vec<u8> {
    tls::fixture("example.org")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    #[tokio::test]
    async fn prepared_tcp_candidate_cannot_relay_or_fallback_after_consent_toggle() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (socket, peer) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut tunnel = Tunnel::fixture_with_digest(socket.unwrap(), "example.org", [1; 32]);
        let mut peer = peer.unwrap().0;
        tunnel.engine.set_enabled(true);
        tunnel.consent = tunnel.engine.policy.consent(false);
        tunnel.engine.set_enabled(false);
        tunnel.engine.set_enabled(true);
        // Even a fallback receipt acquired after re-enable belongs to the
        // original candidate, not the new consent.
        assert!(tunnel.fallback_policy().check().is_err());
        let (client, _app) = tokio::io::duplex(64);
        assert!(matches!(
            tunnel.relay_prefix(client, b"not TLS".to_vec(), None).await,
            Err(ClientError::Open(crate::protocol::ErrorCode::PolicyDenied))
        ));
        use tokio::io::AsyncReadExt;
        let mut received = [0; 1];
        assert_eq!(
            timeout(Duration::from_secs(2), peer.read(&mut received))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[test]
    fn deferred_fallback_cannot_reuse_revoked_policy() {
        let engine = Arc::new(Engine::default());
        let digest = [1; 32];
        engine.authorize_policy(Some(super::super::client_state::LocalPolicy::fixture(
            digest,
        )));
        let authorization = FallbackPolicy {
            engine: engine.clone(),
            digest,
            epoch: engine.policy_epoch(digest).unwrap(),
            scope: None,
            consent: None,
            tcp_evidence: None,
        };
        assert!(authorization.check().is_ok());
        engine.authorize_policy(Some(super::super::client_state::LocalPolicy::fixture(
            [2; 32],
        )));
        assert!(authorization.check().is_err());
        engine.authorize_policy(None);
        assert!(authorization.check().is_err());
        engine.authorize_policy(Some(super::super::client_state::LocalPolicy::fixture(
            digest,
        )));
        assert!(
            authorization.check().is_err(),
            "same digest must not revive fallback"
        );
    }

    #[test]
    fn prepared_tcp_first_flight_binds_name_strategy_and_original_length() {
        let name = "example.org";
        let first = tls::fixture(name);
        let mut with_tail = first.clone();
        with_tail.extend(b"unchanged tail");
        for strategy in Strategy::ALL {
            let prepared = TcpFirstFlight::prepare(&with_tail, name, strategy).unwrap();
            assert_eq!(prepared.original_len, with_tail.len());
            assert_ne!(prepared.wire(), with_tail.as_slice());
            assert!(prepared.wire().ends_with(b"unchanged tail"));
            // Independent TLS record boundary oracle: extract each plaintext
            // record's payload and compare with the original handshake bytes.
            let expected = &first[5..];
            let mut records = &prepared.wire()[..prepared.wire().len() - b"unchanged tail".len()];
            let mut transcript = Vec::new();
            let mut sizes = Vec::new();
            while !records.is_empty() {
                assert_eq!(&records[..3], &first[..3]);
                let len = usize::from(u16::from_be_bytes([records[3], records[4]]));
                sizes.push(len);
                transcript.extend_from_slice(&records[5..5 + len]);
                records = &records[5 + len..];
            }
            assert_eq!(transcript, expected);
            let len = expected.len();
            assert_eq!(
                sizes,
                match strategy {
                    Strategy::Header => vec![4, len - 4],
                    Strategy::Middle => vec![len / 2, len - len / 2],
                    Strategy::Balanced => vec![
                        len / 4,
                        len / 2 - len / 4,
                        len * 3 / 4 - len / 2,
                        len - len * 3 / 4
                    ],
                }
            );
            assert!(TcpFirstFlight::prepare(&first, "wrong.example", strategy).is_none());
            assert!(TcpFirstFlight::prepare(&first[..8], name, strategy).is_none());
            assert!(TcpFirstFlight::prepare(prepared.wire(), name, strategy).is_none());
        }
    }

    #[tokio::test]
    async fn local_tcp_rejection_drops_uncommitted_prefix_without_peer_write() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (target, origin) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut origin = origin.unwrap().0;
        let tunnel = Tunnel::fixture_with_digest(target.unwrap(), "example.org", [1; 32]);
        let (client, mut app) = tokio::io::duplex(64);
        app.write_all(b"not TLS").await.unwrap();
        let result = tunnel.relay_guarded(client, None).await.unwrap();
        let RelayOutcome::Fallback { client, prefix } = result else {
            panic!("expected uncommitted fallback");
        };
        assert_eq!(prefix, b"not T");
        let result = RelayOutcome::Fallback { client, prefix }.require_local();
        assert!(matches!(
            result,
            Err(ClientError::Open(crate::protocol::ErrorCode::PolicyDenied))
        ));
        let mut buf = [0; 8];
        assert_eq!(
            timeout(Duration::from_secs(2), origin.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(
            timeout(Duration::from_secs(2), app.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[test]
    fn udp_first_flight_binds_classification_version_domain_and_real_change() {
        use crate::{protocol::Address, quic_core::wire::Version, reality_quic_wire as wire};
        let name = "example.org";
        let address = Address::Dns(name.into());
        let hello = packet_test_quic_hello(name);
        for (version, candidate, wrong) in [
            (
                Version::V1,
                udp::Candidate::QuicH3(name.into()),
                Version::V2,
            ),
            (
                Version::V2,
                udp::Candidate::QuicV2H3(name.into()),
                Version::V1,
            ),
        ] {
            let first = wire::test_initial(version.wire(), &hello);
            let strategy = UdpStrategy::Quic(version);
            assert!(
                UdpStrategy::select(&address, 443, &candidate, &first, false) == Some(strategy)
            );
            let Some(UdpFirstFlight::Quic(parts)) = strategy.prepare_first(name, &first) else {
                panic!("expected actual QUIC modification");
            };
            assert_eq!(parts.len(), 1);
            assert_ne!(parts[0], first);
            assert_eq!(parts[0].len(), first.len());
            assert_eq!(wire::long(&parts[0]).unwrap().version, version.wire());
            assert!(strategy.prepare_first(name, &parts[0]).is_none());
            assert!(UdpStrategy::Quic(wrong)
                .prepare_first(name, &first)
                .is_none());
            assert!(UdpStrategy::select(&address, 8443, &candidate, &first, true).is_none());
            assert!(UdpStrategy::select(
                &Address::Dns("wrong.example".into()),
                443,
                &candidate,
                &first,
                true
            )
            .is_none());
            assert!(UdpStrategy::select(
                &Address::V4([192, 0, 2, 1]),
                443,
                &candidate,
                &first,
                true
            )
            .is_none());
            let wrong_candidate = match wrong {
                Version::V1 => udp::Candidate::QuicH3(name.into()),
                Version::V2 => udp::Candidate::QuicV2H3(name.into()),
            };
            assert!(UdpStrategy::select(&address, 443, &wrong_candidate, &first, true).is_none());
            let mut damaged = first;
            damaged[100] ^= 1;
            assert!(strategy.prepare_first(name, &damaged).is_none());
        }
    }

    #[test]
    fn udp_first_flight_stun_requires_consent_and_noop_is_not_modify() {
        use crate::protocol::Address;
        let name = "example.org";
        let address = Address::Dns(name.into());
        let candidate = udp::Candidate::StunBinding;
        let mut first = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
        first.extend([7; 12]);
        let strategy = UdpStrategy::StunBinding(udp::BindingStrategy::Fingerprint);
        assert!(UdpStrategy::select(&address, 3478, &candidate, &first, true) == Some(strategy));
        assert!(UdpStrategy::select(&address, 3478, &candidate, &first, false).is_none());
        assert!(UdpStrategy::select(&address, 443, &candidate, &first, true).is_none());
        assert!(UdpStrategy::select(&address, 3478, &udp::Candidate::Stun, &first, true).is_none());
        assert!(
            UdpStrategy::select(&Address::V4([192, 0, 2, 1]), 3478, &candidate, &first, true)
                .is_none()
        );
        let Some(UdpFirstFlight::StunFingerprint(changed)) = strategy.prepare_first(name, &first)
        else {
            panic!("expected actual Binding modification");
        };
        assert_eq!(changed.len(), 28);
        assert_eq!(&changed[4..20], &first[4..20]);
        assert_eq!(&changed[20..24], &[0x80, 0x28, 0, 4]);
        assert!(strategy.prepare_first(name, &changed).is_none());
        assert!(UdpStrategy::StunBinding(udp::BindingStrategy::Plain)
            .prepare_first(name, &first)
            .is_none());
        let mut credential = first;
        credential[3] = 8;
        credential.extend([0, 6, 0, 1, b'x', 0, 0, 0]);
        assert!(strategy.prepare_first(name, &credential).is_none());
    }
    #[test]
    fn udp_evidence_does_not_cross_protocol_versions() {
        use crate::quic_core::wire::Version;
        let engine = Engine::default();
        let address = "192.0.2.1:443".parse().unwrap();
        let key = Key {
            name: "example.org".into(),
            address,
            policy: [1; 32],
            epoch: 1,
            network: network_scope::Scope::fixture(address, 1),
        };
        let _ = engine
            .cache
            .fixture_udp(&key, UdpProbe::Quic(Version::V1), true);
        assert_eq!(
            engine.cached_udp(&key, UdpProbe::Quic(Version::V1)),
            Some(true)
        );
        assert_eq!(engine.cached_udp(&key, UdpProbe::Quic(Version::V2)), None);
        assert_eq!(engine.cached_udp(&key, UdpProbe::Stun), None);
        let _ = engine
            .cache
            .fixture_udp(&key, UdpProbe::Quic(Version::V2), false);
        assert_eq!(
            engine.cached_udp(&key, UdpProbe::Quic(Version::V2)),
            Some(false)
        );
        assert_eq!(
            engine.cached_udp(&key, UdpProbe::Quic(Version::V1)),
            Some(true)
        );
    }

    #[test]
    fn product_quic_requires_transformed_authenticated_application_exchange() {
        use super::diagnostic::{Failure, UdpObservation};
        let verified = UdpObservation {
            received: true,
            verified_tls: true,
            transformed: true,
            rtt: Some(Duration::from_millis(40)),
            result: Ok(Some(200)),
        };
        assert_eq!(
            active_quic_evidence(verified).unwrap().unwrap().rtt,
            verified.rtt
        );
        for observation in [
            UdpObservation {
                transformed: false,
                ..verified
            },
            UdpObservation {
                verified_tls: false,
                ..verified
            },
            UdpObservation {
                received: false,
                ..verified
            },
            UdpObservation {
                result: Ok(Some(302)),
                ..verified
            },
            UdpObservation {
                result: Ok(None),
                ..verified
            },
        ] {
            assert!(active_quic_evidence(observation).unwrap().is_none());
        }
        for failure in [
            Failure::Tls,
            Failure::Protocol,
            Failure::Timeout,
            Failure::Network,
        ] {
            assert!(matches!(
                active_quic_evidence(UdpObservation {
                    result: Err(failure),
                    ..verified
                }),
                Err(ClientError::Tls)
            ));
        }
        assert!(matches!(
            active_quic_evidence(UdpObservation {
                result: Err(Failure::Denied),
                ..verified
            }),
            Err(ClientError::Open(crate::protocol::ErrorCode::PolicyDenied))
        ));
        assert!(active_quic_evidence(UdpObservation {
            received: false,
            verified_tls: false,
            transformed: false,
            rtt: None,
            result: Err(Failure::Timeout),
        })
        .unwrap()
        .is_none());
    }

    #[tokio::test]
    async fn product_udp_preserves_consent_and_protective_refusal_without_network_io() {
        let engine = Arc::new(Engine::default());
        let policy = [1; 32];
        engine.authorize_policy(Some(super::super::client_state::LocalPolicy::fixture(
            policy,
        )));
        engine.set_enabled(true);
        let public: IpAddr = "8.8.8.8".parse().unwrap();
        for version in [
            crate::quic_core::wire::Version::V1,
            crate::quic_core::wire::Version::V2,
        ] {
            // An unsupported port is rejected before target network I/O.
            // No build-level acceptance registry controls this path.
            assert!(matches!(
                engine
                    .open_proxy_udp_checked(
                        "example.org",
                        80,
                        &[public],
                        policy,
                        UdpStrategy::Quic(version)
                    )
                    .await,
                Ok(None)
            ));
        }
        for strategy in [
            UdpStrategy::StunBinding(udp::BindingStrategy::Fingerprint),
            UdpStrategy::StunBinding(udp::BindingStrategy::Plain),
        ] {
            assert!(matches!(
                engine
                    .open_proxy_udp_checked("example.org", 3478, &[public], policy, strategy)
                    .await,
                Ok(None)
            ));
        }
        let private: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(matches!(
            engine
                .open_proxy_udp_checked(
                    "localhost",
                    443,
                    &[private],
                    policy,
                    UdpStrategy::Quic(crate::quic_core::wire::Version::V1)
                )
                .await,
            Err(ClientError::Open(crate::protocol::ErrorCode::PolicyDenied))
        ));
    }

    #[tokio::test]
    async fn disabled_or_private_targets_never_probe() {
        let engine = Arc::new(Engine::default());
        assert!(engine
            .open("example.org", 443, &["8.8.8.8".parse().unwrap()], [1; 32])
            .await
            .is_none());
        assert!(engine
            .open_quic_udp("example.org", 443, &["8.8.8.8".parse().unwrap()], [1; 32])
            .await
            .is_none());
        engine.set_enabled(true);
        assert!(engine
            .open_quic_udp("localhost", 443, &["127.0.0.1".parse().unwrap()], [1; 32])
            .await
            .is_none());
        assert!(engine
            .open_quic_udp("example.org", 53, &["8.8.8.8".parse().unwrap()], [1; 32])
            .await
            .is_none());
        assert!(engine
            .open_quic_udp("example.org", 443, &[], [1; 32])
            .await
            .is_none());
        assert!(engine
            .open("localhost", 443, &["127.0.0.1".parse().unwrap()], [1; 32])
            .await
            .is_none());
        assert!(engine
            .open("example.org", 80, &["8.8.8.8".parse().unwrap()], [1; 32])
            .await
            .is_none());
        assert!(engine
            .open("example.org", 443, &[], [1; 32])
            .await
            .is_none());
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[tokio::test]
    async fn udp_evidence_requires_live_scope_consent_and_policy_and_is_bounded() {
        use crate::quic_core::wire::Version;
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = peer.local_addr().unwrap();
        let network = (0..16)
            .find_map(|_| network_scope::observe(address))
            .unwrap();
        let engine = Arc::new(Engine::default());
        let policy = [1; 32];
        engine.authorize_policy(Some(super::super::client_state::LocalPolicy::fixture(
            policy,
        )));
        engine.set_enabled(true);
        engine.set_stun_enabled(true);
        let key = Key {
            name: "example.org".into(),
            address,
            policy,
            epoch: engine.policy_epoch(policy).unwrap(),
            network,
        };
        let (socket, admission) = scoped_udp(address, network).await.unwrap();
        let mut verified = VerifiedUdp {
            socket,
            lease: Lease::new(),
            _admission: admission,
            strategy: UdpStrategy::StunBinding(udp::BindingStrategy::Fingerprint),
            consent: engine.policy.consent(true),
            engine: engine.clone(),
            key: key.clone(),
        };
        assert!(!verified.admissible().unwrap());
        verified.lease = engine
            .remember_udp(key.clone(), UdpProbe::Stun, true)
            .unwrap();
        assert!(verified.admissible().unwrap());
        engine.set_stun_enabled(false);
        assert!(!verified.admissible().unwrap());
        engine.set_stun_enabled(true);
        assert!(!verified.admissible().unwrap());
        assert!(verified.check_live().is_err());
        assert!(verified.fallback_policy().check().is_err());
        let old = verified.lease.clone();
        drop(verified);
        let (socket, admission) = scoped_udp(address, network).await.unwrap();
        let verified = VerifiedUdp {
            socket,
            lease: engine
                .remember_udp(key.clone(), UdpProbe::Stun, true)
                .unwrap(),
            _admission: admission,
            strategy: UdpStrategy::StunBinding(udp::BindingStrategy::Fingerprint),
            consent: engine.policy.consent(true),
            engine: engine.clone(),
            key: key.clone(),
        };
        engine.fail_udp(&key, UdpProbe::Stun, &old);
        assert!(
            verified.admissible().unwrap(),
            "late failure must not invalidate fresh UDP evidence"
        );
        verified.failed();
        assert_eq!(engine.cached_udp(&key, UdpProbe::Stun), Some(false));
        assert!(!verified.admissible().unwrap());
        let _ = engine.remember_udp(key.clone(), UdpProbe::Quic(Version::V2), true);
        assert_eq!(engine.cached_udp(&key, UdpProbe::Quic(Version::V1)), None);
        for i in 0..129 {
            let mut other = key.clone();
            other.name = format!("host{i}.example.org");
            let _ = engine.remember_udp(other, UdpProbe::Stun, true);
        }
        assert_eq!(engine.cache.fixture_size(), 128);
        assert_eq!(engine.cached_udp(&key, UdpProbe::Stun), None);
        engine.cache.fixture_expire();
        assert_eq!(engine.cached_udp(&key, UdpProbe::Stun), None);
        assert_eq!(engine.cache.fixture_size(), 0);
        let fallback = verified.fallback_policy();
        engine.set_enabled(false);
        engine.set_enabled(true);
        assert!(verified.check_live().is_err());
        assert!(fallback.check().is_err());
        engine.retire();
        engine.authorize_policy(Some(super::super::client_state::LocalPolicy::fixture(
            policy,
        )));
        assert!(verified.admissible().is_err());
        assert!(fallback.check().is_err());
        assert!(
            peer.try_recv_from(&mut [0; 1]).is_err(),
            "scope/cache checks must not send"
        );
    }

    #[tokio::test]
    async fn authorized_engine_rejects_invalid_scope_before_network_io() {
        let engine = Arc::new(Engine::default());
        let policy = [1; 32];
        engine.authorize_policy(Some(super::super::client_state::LocalPolicy::fixture(
            policy,
        )));
        engine.set_enabled(true);
        engine.set_stun_enabled(true);
        assert!(matches!(
            engine
                .open_checked("localhost", 443, &["127.0.0.1".parse().unwrap()], policy)
                .await,
            Err(ClientError::Open(crate::protocol::ErrorCode::PolicyDenied))
        ));
        let public: IpAddr = "8.8.8.8".parse().unwrap();
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let v2 = UdpStrategy::Quic(crate::quic_core::wire::Version::V2);
        assert!(matches!(
            engine
                .open_udp_checked("example.org", 443, &[local], policy, v2)
                .await,
            Err(ClientError::Open(crate::protocol::ErrorCode::PolicyDenied))
        ));
        assert!(matches!(
            engine
                .open_udp_checked("example.org", 80, &[public], policy, v2)
                .await,
            Ok(None)
        ));
        for (name, ips) in [
            ("invalid/name", vec![public]),
            ("example.org", vec![]),
            ("example.org", vec![public, local]),
            ("example.org", vec![public; 65]),
        ] {
            assert!(engine.open(name, 443, &ips, policy).await.is_none());
            assert!(engine
                .open_quic_udp(name, 443, &ips, policy)
                .await
                .is_none());
            assert!(engine
                .open_stun_udp(name, 3478, &ips, policy)
                .await
                .is_none());
        }
        assert!(engine
            .open("example.org", 80, &[public], policy)
            .await
            .is_none());
        assert!(engine
            .open_quic_udp("example.org", 80, &[public], policy)
            .await
            .is_none());
        assert!(engine
            .open_stun_udp("example.org", 443, &[public], policy)
            .await
            .is_none());
        engine.retire();
        assert!(matches!(
            engine
                .open_udp_checked("example.org", 443, &[public], policy, v2)
                .await,
            Err(ClientError::Open(crate::protocol::ErrorCode::PolicyDenied))
        ));
        assert!(engine
            .open_stun_udp("example.org", 3478, &[public], policy)
            .await
            .is_none());
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[tokio::test]
    async fn guarded_relay_preserves_exact_first_flight_and_never_replays_after_alert() {
        use tokio::io::AsyncReadExt;
        async fn pair() -> (TcpStream, TcpStream) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (a, b) = tokio::join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept()
            );
            (a.unwrap(), b.unwrap().0)
        }
        for alert in [true, false] {
            timeout(Duration::from_secs(8), async {
                let (app, client) = pair().await;
                let (target, mut origin) = pair().await;
                let mut tunnel = Tunnel::fixture_with_digest(target, "example.org", [1; 32]);
                tunnel.key.network = (0..16)
                    .find_map(|_| network_scope::observe(tunnel.key.address))
                    .unwrap();
                tunnel.engine.set_enabled(true);
                tunnel.consent = tunnel.engine.policy.consent(false);
                tunnel.lease = tunnel
                    .engine
                    .cache
                    .remember(&tunnel.key, Verdict::Verified(Strategy::Header))
                    .unwrap();
                let expected = tls::transform(
                    &tls::fixture("example.org"),
                    "example.org",
                    Strategy::Header,
                )
                .unwrap();
                let mut app = app;
                app.write_all(&tls::fixture("example.org")).await.unwrap();
                let wire = if alert {
                    vec![21, 3, 3, 0, 2, 2, 40]
                } else {
                    let mut message = vec![2, 0, 0, 38, 3, 3];
                    message.extend([1; 32]);
                    message.extend([0, 0x13, 1, 0]);
                    let mut wire = vec![22, 3, 3, 0, message.len() as u8];
                    wire.extend(message);
                    wire
                };
                let io = async {
                    let mut got = vec![0; expected.len()];
                    origin.read_exact(&mut got).await.unwrap();
                    assert_eq!(got, expected);
                    origin.write_all(&wire).await.unwrap();
                    let mut actual = vec![0; wire.len()];
                    app.read_exact(&mut actual).await.unwrap();
                    assert_eq!(actual, wire);
                    if !alert {
                        app.write_all(b"upload").await.unwrap();
                        let mut up = [0; 6];
                        origin.read_exact(&mut up).await.unwrap();
                        assert_eq!(&up, b"upload");
                        origin.write_all(b"download").await.unwrap();
                        let mut down = [0; 8];
                        app.read_exact(&mut down).await.unwrap();
                        assert_eq!(&down, b"download");
                        app.shutdown().await.unwrap();
                        origin.shutdown().await.unwrap();
                    }
                };
                let (result, ()) = tokio::join!(tunnel.relay_guarded(client, None), io);
                if alert {
                    assert!(matches!(result, Err(ClientError::Tls)));
                } else {
                    assert!(matches!(result, Ok(RelayOutcome::Finished)));
                }
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn real_tls_peer_accepts_native_record_strategies_and_rejects_wrong_name() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let certificate = cert.cert.der().clone();
        let mut roots = crate::pki::TrustRoots::empty();
        roots.add(certificate.clone()).unwrap();
        let config = tls::tls_config(roots).unwrap();
        let acceptor = crate::test_tls::Acceptor::new(
            &[certificate],
            &rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into(),
            b"",
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        timeout(Duration::from_secs(10), async {
            for (name, strategy, expected) in [
                ("localhost", Strategy::Header, true),
                ("localhost", Strategy::Middle, true),
                ("localhost", Strategy::Balanced, true),
                ("wrong.invalid", Strategy::Header, false),
            ] {
                let (probe_done, keep_peer_open) = tokio::sync::oneshot::channel();
                let server = async {
                    let (socket, _) = listener.accept().await.unwrap();
                    match acceptor.accept(socket).await {
                        Ok(stream) => {
                            // The probe must deliver Finished, yet must not
                            // wait for the authenticated peer to close.
                            keep_peer_open.await.unwrap();
                            drop(stream);
                            true
                        }
                        Err(_) => false,
                    }
                };
                let client = async {
                    let result = tls::probe(name, address, None, strategy, config.clone()).await;
                    let _ = probe_done.send(());
                    result
                };
                let (server_ok, client_ok) = tokio::join!(server, client);
                assert_eq!(client_ok.is_some(), expected);
                assert_eq!(server_ok, expected);
            }
        })
        .await
        .unwrap();
    }
    /// The peer is an independent Python/OpenSSL TLS implementation with a
    /// deliberately narrow synthetic record filter. This exercises the
    /// actual Rust probe AND actual proxy relay, not the transform helper
    /// in isolation. No real network or public-IP exception is required.
    #[cfg(any(
        target_os = "linux",
        all(target_os = "windows", target_arch = "x86_64")
    ))]
    #[tokio::test]
    async fn independent_openssl_record_filter_and_application_exchange() {
        independent_openssl_family("127.0.0.1", "4").await;
        independent_openssl_family("::1", "6").await;
    }

    #[cfg(any(
        target_os = "linux",
        all(target_os = "windows", target_arch = "x86_64")
    ))]
    async fn independent_openssl_family(host: &str, family: &str) {
        use std::{
            io::{BufRead, BufReader},
            process::{Child, Command, Stdio},
        };
        use tokio::io::AsyncReadExt;
        const PING: &[u8] = b"theia-dpi-ping";
        const PONG: &[u8] = b"theia-dpi-pong";
        struct ChildGuard(Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        struct FixtureDir(std::path::PathBuf);
        impl Drop for FixtureDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        use ring::rand::{SecureRandom, SystemRandom};
        let mut random = [0; 16];
        SystemRandom::new().fill(&mut random).unwrap();
        let unique: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let directory = FixtureDir(std::env::temp_dir().join(format!("theia-dpi-{unique}")));
        std::fs::create_dir(&directory.0).unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_path = directory.0.join("cert.pem");
        let key_path = directory.0.join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
        let mut roots = crate::pki::TrustRoots::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let config = tls::tls_config(roots.clone()).unwrap();
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../scripts/anti-dpi-tls-peer.py");
        let python = std::env::var_os("THEIA_DPI_PYTHON").unwrap_or_else(|| {
            if cfg!(windows) {
                "python".into()
            } else {
                "python3".into()
            }
        });
        let mut peer = ChildGuard(
            Command::new(python)
                .arg(script)
                .arg("--cert")
                .arg(&cert_path)
                .arg("--key")
                .arg(&key_path)
                .arg("--family")
                .arg(family)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        let stdout = peer.0.stdout.take().unwrap();
        let (events, incoming) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if events.send(line).is_err() {
                    break;
                }
            }
        });
        let ready = incoming.recv_timeout(Duration::from_secs(10)).unwrap();
        let port: u16 = ready.strip_prefix("READY ").unwrap().parse().unwrap();
        let address = SocketAddr::new(host.parse().unwrap(), port);

        async fn application(
            socket: TcpStream,
            config: Arc<crate::pki::TrustRoots>,
        ) -> std::io::Result<()> {
            use crate::net::boringssl;
            let connector = boringssl::connector(
                "localhost",
                &crate::own_tls::Trust::Roots((*config).clone()),
                boringssl::Profile::Application,
            )
            .map_err(|_| std::io::Error::other(boringssl::TlsFailure))?;
            let ssl = boringssl::client_ssl(&connector, "localhost")
                .map_err(|_| std::io::Error::other(boringssl::TlsFailure))?;
            let mut tls = boringssl::connect(ssl, socket).await?;
            tls.write_all(PING).await?;
            let mut reply = [0; PONG.len()];
            tls.read_exact(&mut reply).await?;
            assert_eq!(reply.as_slice(), PONG);
            tls.shutdown().await?;
            let mut tail = Vec::new();
            tls.read_to_end(&mut tail).await?;
            assert!(tail.is_empty());
            Ok(())
        }

        // Ordinary TLS reaches the peer without the filter, and the same
        // ordinary TLS fails once the synthetic filter is enabled.
        timeout(
            Duration::from_secs(10),
            application(TcpStream::connect(address).await.unwrap(), config.clone()),
        )
        .await
        .unwrap()
        .unwrap();
        let blocked = timeout(
            Duration::from_secs(10),
            application(TcpStream::connect(address).await.unwrap(), config.clone()),
        )
        .await
        .unwrap();
        assert!(blocked.is_err(), "unmodified control must fail");

        for strategy in Strategy::ALL {
            let verdict = tls::probe_guarded(
                "localhost",
                address,
                None,
                strategy,
                config.clone(),
                ATTEMPT,
                || true,
            )
            .await;
            assert_eq!(verdict, tls::ProbeVerdict::Verified);
            let listener = tokio::net::TcpListener::bind(SocketAddr::new(address.ip(), 0))
                .await
                .unwrap();
            let (app, accepted) = tokio::join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept()
            );
            let app = app.unwrap();
            let local = accepted.unwrap().0;
            let target = TcpStream::connect(address).await.unwrap();
            let mut tunnel = Tunnel::fixture_with_digest(target, "localhost", [1; 32]);
            tunnel.strategy = strategy;
            tunnel.key.network = (0..16)
                .find_map(|_| network_scope::observe(address))
                .unwrap();
            tunnel.engine.set_enabled(true);
            tunnel.consent = tunnel.engine.policy.consent(false);
            tunnel.lease = tunnel
                .engine
                .cache
                .remember(&tunnel.key, Verdict::Verified(strategy))
                .unwrap();
            let flow = super::super::flow::FlowTable::shared()
                .begin(
                    tunnel.engine.policy.clone(),
                    super::super::flow::Protocol::Tcp,
                    crate::protocol::Address::Dns("localhost".into()),
                    port,
                    tunnel.key.policy,
                    super::super::PacketAction::Modify,
                )
                .unwrap();
            let (relay, application_result) = timeout(Duration::from_secs(10), async {
                tokio::join!(
                    tunnel.relay_guarded(local, Some(&flow)),
                    application(app, config.clone())
                )
            })
            .await
            .unwrap();
            assert!(matches!(relay, Ok(RelayOutcome::Finished)));
            application_result.unwrap();
            assert!(flow.committed(super::super::PacketAction::Modify));
        }

        // Independently observe the exact Anti-DPI HTTPS diagnostic transport,
        // not only the production relay or a TLS handshake reachability probe.
        let scope = network_scope::observe(address).unwrap();
        let live = || true;
        let probe = |strategy| {
            diagnostic::https(
                "localhost",
                address,
                scope,
                strategy,
                &roots,
                &live,
                tokio::time::Instant::now() + Duration::from_secs(6),
            )
        };
        let baseline = probe(None).await;
        assert_eq!(baseline.result, Ok(200), "{baseline:?}");
        assert!(baseline.verified_tls && !baseline.transformed);
        let blocked = probe(None).await;
        assert!(
            matches!(
                blocked.result,
                Err(diagnostic::Failure::Network | diagnostic::Failure::Timeout)
            ),
            "{blocked:?}"
        );
        assert!(!blocked.verified_tls && !blocked.transformed);
        for strategy in Strategy::ALL {
            let result = probe(Some(strategy)).await;
            assert_eq!(result.result, Ok(200), "{result:?}");
            assert!(result.connected && result.verified_tls && result.transformed);
        }

        for expected in [
            "PASS baseline records=1 handshake=1 exchange=1",
            "PASS blocked records=1 handshake=0 exchange=0",
            "PASS header-probe records=2 handshake=1 exchange=0",
            "PASS header records=2 handshake=1 exchange=1",
            "PASS middle-probe records=2 handshake=1 exchange=0",
            "PASS middle records=2 handshake=1 exchange=1",
            "PASS balanced-probe records=4 handshake=1 exchange=0",
            "PASS balanced records=4 handshake=1 exchange=1",
            "PASS https-baseline records=1 handshake=1 exchange=1",
            "PASS https-blocked records=1 handshake=0 exchange=0",
            "PASS https-header records=2 handshake=1 exchange=1",
            "PASS https-middle records=2 handshake=1 exchange=1",
            "PASS https-balanced records=4 handshake=1 exchange=1",
        ] {
            let actual = incoming.recv_timeout(Duration::from_secs(10)).unwrap();
            assert_eq!(actual, expected);
            println!("{actual}");
        }
        let version = incoming.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(version.starts_with("OPENSSL "));
        println!("{version}");
        assert!(peer.0.wait().unwrap().success());
        reader.join().unwrap();
    }
}
