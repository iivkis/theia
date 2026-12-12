//! Shared client flow lifetime and irreversible first-payload authorization.
//! Compatibility ingress uses synthetic IDs; native backends must bind their
//! platform flow identities to this same table before forwarding any payload.
use super::{
    packet::FlowKey,
    policy_lease::{PolicyLease, PolicyState},
    PacketAction,
};
use crate::{
    client::ClientError,
    protocol::{Address, ErrorCode},
};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
};

pub(crate) use super::MAX_CLIENT_FLOWS as MAX_FLOWS;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    Tcp,
    Udp,
}

#[derive(Clone, PartialEq, Eq)]
struct Identity {
    protocol: Protocol,
    target: Address,
    port: u16,
    digest: [u8; 32],
    configured: PacketAction,
    native: Option<FlowKey>,
    diagnostic: bool,
}

struct Entry {
    identity: Identity,
    committed: Option<PacketAction>,
}

#[derive(Default)]
struct State {
    next: u64,
    entries: HashMap<u64, Entry>,
    native: HashMap<FlowKey, u64>,
}

/// One bounded table for the client process, including retained generations.
/// Never evict an active flow to make room for a new one.
pub(crate) struct FlowTable {
    state: Mutex<State>,
    capacity: usize,
    allow_redirect: bool,
}

impl FlowTable {
    fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(State::default()),
            capacity,
            allow_redirect: true,
        }
    }

    #[cfg(any(windows, test))]
    fn local_only(capacity: usize) -> Self {
        Self {
            allow_redirect: false,
            ..Self::new(capacity)
        }
    }

    #[cfg(windows)]
    pub(crate) fn standalone() -> Arc<Self> {
        Arc::new(Self::local_only(MAX_FLOWS))
    }

    pub(crate) fn shared() -> Arc<Self> {
        static TABLE: OnceLock<Arc<FlowTable>> = OnceLock::new();
        TABLE.get_or_init(|| Arc::new(Self::new(MAX_FLOWS))).clone()
    }

    /// Active relay counts in pending/Pass/Modify/Redirect order. No
    /// endpoint, process identity or payload leaves the table.
    pub(crate) fn counts(&self) -> Option<[u16; 4]> {
        let state = self.state.lock().ok()?;
        let mut counts = [0u16; 4];
        for entry in state
            .entries
            .values()
            .filter(|entry| !entry.identity.diagnostic)
        {
            let index = match entry.committed {
                None => 0,
                Some(PacketAction::Pass) => 1,
                Some(PacketAction::Modify) => 2,
                Some(PacketAction::Redirect) => 3,
                Some(PacketAction::Drop) => return None,
            };
            counts[index] = counts[index].checked_add(1)?;
        }
        Some(counts)
    }

    #[cfg(test)]
    pub(crate) fn begin(
        self: &Arc<Self>,
        engine: Arc<PolicyState>,
        protocol: Protocol,
        target: Address,
        port: u16,
        digest: [u8; 32],
        configured: PacketAction,
    ) -> Result<FlowLease, ClientError> {
        self.begin_pinned(engine.pin(digest)?, protocol, target, port, configured)
    }

    pub(crate) fn begin_pinned(
        self: &Arc<Self>,
        policy: PolicyLease,
        protocol: Protocol,
        target: Address,
        port: u16,
        configured: PacketAction,
    ) -> Result<FlowLease, ClientError> {
        self.begin_inner(policy, protocol, target, port, configured, None, false)
    }

    pub(crate) fn begin_native(
        self: &Arc<Self>,
        engine: Arc<PolicyState>,
        key: FlowKey,
        digest: [u8; 32],
        configured: PacketAction,
    ) -> Result<FlowLease, ClientError> {
        let target = match key.destination.ip() {
            std::net::IpAddr::V4(ip) => Address::V4(ip.octets()),
            std::net::IpAddr::V6(ip) => Address::V6(ip.octets()),
        };
        self.begin_native_target_pinned(engine.pin(digest)?, key, target, configured)
    }

    /// Keep the native tuple separate from the logical target, so a TUN
    /// adapter can use a validated virtual DNS mapping without dialing the
    /// synthetic IP. The caller must classify and validate DNS/ACL first;
    /// this table does not grant network or kernel ownership.
    pub(crate) fn begin_native_target_pinned(
        self: &Arc<Self>,
        policy: PolicyLease,
        key: FlowKey,
        target: Address,
        configured: PacketAction,
    ) -> Result<FlowLease, ClientError> {
        self.begin_native_inner(policy, key, target, configured, false)
    }

    /// Diagnostic entries use the same capacity and native ownership index,
    /// but are excluded from production flow counters. A caller still needs
    /// a distinct trusted policy lease and exact native reservation.
    #[cfg(any(all(windows, target_arch = "x86_64"), test))]
    pub(crate) fn begin_native_diagnostic(
        self: &Arc<Self>,
        policy: PolicyLease,
        key: FlowKey,
        target: Address,
        configured: PacketAction,
    ) -> Result<FlowLease, ClientError> {
        if self.allow_redirect {
            return Err(denied());
        }
        self.begin_native_inner(policy, key, target, configured, true)
    }

    fn begin_native_inner(
        self: &Arc<Self>,
        policy: PolicyLease,
        mut key: FlowKey,
        target: Address,
        configured: PacketAction,
        diagnostic: bool,
    ) -> Result<FlowLease, ClientError> {
        // Single native owner in one isolated namespace/compartment. A
        // missing interface on an accepted socket must not create another
        // owner for the exact same transport tuple. Scoped IPv6 is rejected
        // at native ingress, so this is deliberately conservative.
        key.interface = 0;
        use super::packet::Transport;
        let protocol = match key.transport {
            Transport::Tcp => Protocol::Tcp,
            Transport::Udp => Protocol::Udp,
        };
        self.begin_inner(
            policy,
            protocol,
            target,
            key.destination.port(),
            configured,
            Some(key),
            diagnostic,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn begin_inner(
        self: &Arc<Self>,
        policy: PolicyLease,
        protocol: Protocol,
        target: Address,
        port: u16,
        configured: PacketAction,
        native: Option<FlowKey>,
        diagnostic: bool,
    ) -> Result<FlowLease, ClientError> {
        if port == 0
            || configured == PacketAction::Drop
            || (!self.allow_redirect && configured == PacketAction::Redirect)
        {
            return Err(denied());
        }
        policy.check()?;
        let modify_witness = if !self.allow_redirect && configured == PacketAction::Modify {
            OnceLock::from(policy.modify_consent().ok_or_else(denied)?)
        } else {
            OnceLock::new()
        };
        let digest = policy.digest();
        let identity = Identity {
            protocol,
            target,
            port,
            digest,
            configured,
            native,
            diagnostic,
        };
        let mut state = self.state.lock().map_err(|_| denied())?;
        if state.entries.len() >= self.capacity {
            return Err(ClientError::Open(ErrorCode::ResourceLimit));
        }
        if native.is_some_and(|key| state.native.contains_key(&key)) {
            return Err(denied());
        }
        let id = state
            .next
            .checked_add(1)
            .ok_or(ClientError::Open(ErrorCode::ResourceLimit))?;
        state.next = id;
        state.entries.insert(
            id,
            Entry {
                identity: identity.clone(),
                committed: None,
            },
        );
        if let Some(key) = native {
            state.native.insert(key, id);
        }
        Ok(FlowLease {
            table: self.clone(),
            id,
            identity,
            policy,
            modify_witness,
            cancellation: FlowCancellation::default(),
        })
    }
}

pub(crate) use super::client_flow_summary as summary;

fn denied() -> ClientError {
    ClientError::Open(ErrorCode::PolicyDenied)
}

/// Irreversible revocation shared by an ingress owner and its handoffs.
#[derive(Clone, Default)]
pub(crate) struct FlowCancellation(Arc<CancellationState>);

#[derive(Default)]
struct CancellationState {
    retired: AtomicBool,
    retirement: tokio::sync::Notify,
}

impl FlowCancellation {
    pub(crate) fn live(&self) -> bool {
        !self.0.retired.load(Ordering::Acquire)
    }

    #[cfg(any(all(windows, target_arch = "x86_64"), test))]
    pub(crate) fn retire(&self) {
        if !self.0.retired.swap(true, Ordering::AcqRel) {
            self.0.retirement.notify_waiters();
        }
    }

    async fn wait_retired(&self) {
        loop {
            let notified = self.0.retirement.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.live() {
                return;
            }
            notified.await;
        }
    }

    #[cfg(any(all(windows, target_arch = "x86_64"), test))]
    pub(crate) async fn guard<T>(
        &self,
        operation: impl std::future::Future<Output = Result<T, ClientError>>,
    ) -> Result<T, ClientError> {
        tokio::select! {
            biased;
            _ = self.wait_retired() => Err(denied()),
            result = operation => {
                let value = result?;
                if !self.live() {
                    return Err(denied());
                }
                Ok(value)
            }
        }
    }
}

/// Kept by the actual relay until completion, error or cancellation.
pub(crate) struct FlowLease {
    table: Arc<FlowTable>,
    id: u64,
    identity: Identity,
    policy: PolicyLease,
    // Standalone pins at admission; SmartTheia pins at Modify commitment.
    // Once set, no consent transition may reauthorize this flow.
    modify_witness: OnceLock<u64>,
    // The ingress owner may revoke this incarnation while downstream
    // receipts still hold references. Quota/tuple ownership remains
    // reserved until the last reference drops.
    cancellation: FlowCancellation,
}

impl FlowLease {
    pub(crate) fn digest(&self) -> [u8; 32] {
        self.policy.digest()
    }

    /// Every ingress, including explicit proxy requests, pins the same
    /// policy generation. A reaccepted digest cannot revive revoked flows.
    pub(crate) fn check_pending(&self) -> Result<(), ClientError> {
        if !self.cancellation.live() {
            return Err(denied());
        }
        self.policy.check()
    }

    /// Retire only this flow, not its policy generation or siblings.
    #[cfg(any(all(windows, target_arch = "x86_64"), test))]
    pub(crate) fn retire(&self) {
        self.cancellation.retire();
    }

    pub(crate) fn check_live(&self, action: PacketAction) -> Result<(), ClientError> {
        self.check_pending()?;
        if action == PacketAction::Modify {
            self.check_modify_consent()?;
        }
        Ok(())
    }

    fn check_modify_consent(&self) -> Result<u64, ClientError> {
        let current = self.policy.modify_consent().ok_or_else(denied)?;
        match self.modify_witness.get() {
            Some(witness) if *witness == current => Ok(current),
            None if self.table.allow_redirect => Ok(current),
            _ => Err(denied()),
        }
    }

    pub(crate) fn actual_action(&self) -> Result<Option<PacketAction>, ClientError> {
        let state = self.table.state.lock().map_err(|_| denied())?;
        let entry = state.entries.get(&self.id).ok_or_else(denied)?;
        if entry.identity != self.identity {
            return Err(denied());
        }
        Ok(entry.committed)
    }

    /// Reauthorize at the real output boundary, returning the committed
    /// action with one identity lookup for strategy-specific checks.
    pub(crate) fn check_delivery(&self) -> Result<PacketAction, ClientError> {
        let action = self.actual_action()?.ok_or_else(denied)?;
        self.check_live(action)?;
        Ok(action)
    }

    fn check_guard(&self) -> Result<(), ClientError> {
        match self.actual_action()? {
            Some(action) => self.check_live(action),
            None if !self.table.allow_redirect => self.check_live(self.identity.configured),
            None => self.check_pending(),
        }
    }

    /// Idle flows must close on expiry, digest/consent revocation or runtime
    /// retirement even when neither side is sending application bytes.
    pub(crate) async fn wait_revoked(&self) -> ClientError {
        tokio::select! {
            biased;
            _ = self.cancellation.wait_retired() => denied(),
            error = self.policy.wait_revoked(|| self.check_guard()) => error,
        }
    }

    /// Cancel owned egress work or an idle relay on revocation. A pending
    /// Modify flow may still use the existing permitted SmartTheia fallback;
    /// after commitment the selected action's consent is mandatory.
    pub(crate) async fn guard<T>(
        &self,
        operation: impl std::future::Future<Output = Result<T, ClientError>>,
    ) -> Result<T, ClientError> {
        tokio::select! {
            biased;
            error = self.wait_revoked() => Err(error),
            result = operation => {
                let value = result?;
                // The operation may finish in the same poll that revokes
                // its authorization. Never return stale successful evidence.
                self.check_guard()?;
                Ok(value)
            },
        }
    }

    /// Resolve the exact native ownership entry and committed action
    /// under one table lock. Never retain the lock across external checks.
    #[cfg(any(
        target_os = "linux",
        all(target_os = "windows", target_arch = "x86_64")
    ))]
    fn native_action(
        &self,
        mut key: FlowKey,
        digest: [u8; 32],
        configured: PacketAction,
    ) -> Result<Option<PacketAction>, ClientError> {
        key.interface = 0;
        if self.identity.native != Some(key)
            || self.identity.digest != digest
            || self.identity.configured != configured
        {
            return Err(denied());
        }
        let state = self.table.state.lock().map_err(|_| denied())?;
        let entry = state.entries.get(&self.id).ok_or_else(denied)?;
        if state.native.get(&key) != Some(&self.id) || entry.identity != self.identity {
            return Err(denied());
        }
        Ok(entry.committed)
    }

    /// Check a live native flow without committing payload. This is not a
    /// kernel identity; the platform adapter owns its separate incarnation.
    #[cfg(any(
        target_os = "linux",
        all(target_os = "windows", target_arch = "x86_64")
    ))]
    pub(crate) fn check_native(
        &self,
        key: FlowKey,
        digest: [u8; 32],
        configured: PacketAction,
    ) -> Result<(), ClientError> {
        self.native_action(key, digest, configured)?;
        self.check_pending()
    }

    /// Local TUN output: empty TCP control frames may precede commitment;
    /// application payload requires the exact, irreversible local action.
    #[cfg(any(all(windows, target_arch = "x86_64"), all(test, target_os = "linux")))]
    pub(crate) fn check_native_io(
        &self,
        key: FlowKey,
        digest: [u8; 32],
        configured: PacketAction,
        payload: bool,
    ) -> Result<(), ClientError> {
        if self.table.allow_redirect {
            return Err(denied());
        }
        match self.native_action(key, digest, configured)? {
            Some(action) if action == configured => self.check_live(action),
            None if !payload && self.identity.protocol == Protocol::Tcp => {
                self.check_live(configured)
            }
            _ => Err(denied()),
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn check_native_delivery(
        &self,
        key: FlowKey,
        digest: [u8; 32],
    ) -> Result<(), ClientError> {
        self.check_native_io(key, digest, self.identity.configured, true)
    }

    #[cfg(any(
        target_os = "linux",
        all(target_os = "windows", target_arch = "x86_64")
    ))]
    pub(crate) fn committed(&self, action: PacketAction) -> bool {
        if self.check_live(action).is_err() {
            return false;
        }
        self.table
            .state
            .lock()
            .ok()
            .and_then(|state| {
                state
                    .entries
                    .get(&self.id)
                    .map(|entry| entry.identity == self.identity && entry.committed == Some(action))
            })
            .unwrap_or(false)
    }

    /// Called immediately before the first attempted payload write, not
    /// after a successful write. A partial write is never permission to retry.
    pub(crate) fn commit(&self, action: PacketAction) -> Result<(), ClientError> {
        let mut state = self.table.state.lock().map_err(|_| denied())?;
        let entry = state.entries.get_mut(&self.id).ok_or_else(denied)?;
        if entry.identity != self.identity {
            return Err(denied());
        }
        if let Some(committed) = entry.committed {
            return if committed == action {
                self.check_live(action)
            } else {
                Err(denied())
            };
        }
        if action == PacketAction::Drop
            || (action != self.identity.configured
                && !(self.table.allow_redirect
                    && self.identity.configured == PacketAction::Modify
                    && action == PacketAction::Redirect))
        {
            return Err(denied());
        }
        self.check_pending()?;
        if action == PacketAction::Modify {
            let generation = self.check_modify_consent()?;
            if *self.modify_witness.get_or_init(|| generation) != generation {
                return Err(denied());
            }
        }
        entry.committed = Some(action);
        Ok(())
    }
}

impl Drop for FlowLease {
    fn drop(&mut self) {
        if let Ok(mut state) = self.table.state.lock() {
            state.entries.remove(&self.id);
            if let Some(key) = self.identity.native {
                if state.native.get(&key) == Some(&self.id) {
                    state.native.remove(&key);
                }
            }
        }
    }
}

pub(super) use crate::relay_liveness::poll_io_checked;

pub(super) async fn write_once_checked<E>(
    output: &mut (impl tokio::io::AsyncWrite + Unpin),
    bytes: &[u8],
    check: impl FnMut() -> Result<(), E>,
    io_error: impl Fn(std::io::Error) -> E,
) -> Result<usize, E> {
    poll_io_checked(
        |cx| std::pin::Pin::new(&mut *output).poll_write(cx, bytes),
        check,
        io_error,
    )
    .await
}

/// A cheap local latch, used directly at the actual egress writer.
/// Only the first send acquires the shared table lock. Native writes
/// also revalidate the pinned policy on each subsequent attempt.
pub(crate) struct FirstSend<'a> {
    flow: Option<&'a FlowLease>,
    action: PacketAction,
    started: bool,
}
impl<'a> FirstSend<'a> {
    pub(crate) fn new(flow: Option<&'a FlowLease>, action: PacketAction) -> Self {
        Self {
            flow,
            action,
            started: false,
        }
    }
    pub(crate) fn attempt(&mut self) -> Result<(), ClientError> {
        if let Some(flow) = self.flow {
            if !self.started {
                flow.commit(self.action)?;
            } else {
                flow.check_live(self.action)?;
            }
        }
        self.started = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (Arc<FlowTable>, Arc<PolicyState>) {
        setup_with_capacity(1)
    }

    fn setup_with_capacity(capacity: usize) -> (Arc<FlowTable>, Arc<PolicyState>) {
        let table = Arc::new(FlowTable::new(capacity));
        let engine = Arc::new(PolicyState::default());
        engine.authorize_policy(Some(super::super::client_state::LocalPolicy::fixture(
            [1; 32],
        )));
        engine.set_enabled(true);
        (table, engine)
    }

    fn begin(
        table: &Arc<FlowTable>,
        engine: &Arc<PolicyState>,
        action: PacketAction,
    ) -> Result<FlowLease, ClientError> {
        table.begin(
            engine.clone(),
            Protocol::Tcp,
            Address::V4([192, 0, 2, 1]),
            443,
            [1; 32],
            action,
        )
    }

    #[tokio::test]
    async fn pending_tcp_write_rechecks_before_polling_writer_again() {
        use std::{
            future::Future,
            task::{Context, Poll, Waker},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (table, engine) = setup();
        let flow = begin(&table, &engine, PacketAction::Pass).unwrap();
        let (mut output, mut peer) = tokio::io::duplex(1);
        output.write_all(b"a").await.unwrap();
        let mut first = FirstSend::new(Some(&flow), PacketAction::Pass);
        let mut write = Box::pin(write_once_checked(
            &mut output,
            b"b",
            || first.attempt(),
            |_| ClientError::Io,
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(write.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(flow.actual_action().unwrap(), Some(PacketAction::Pass));
        engine.retire();
        let mut byte = [0; 1];
        peer.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"a");
        assert_eq!(write.as_mut().poll(&mut cx), Poll::Ready(Err(denied())));
        drop(write);
        drop(output);
        assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    }

    #[test]
    fn preflight_policy_pin_is_not_reacquired_on_flow_creation() {
        let (table, policy) = setup();
        let lease = policy.pin([1; 32]).unwrap();
        policy.authorize_policy(None);
        policy.authorize_policy(Some(super::super::client_state::LocalPolicy::fixture(
            [1; 32],
        )));
        assert!(table
            .begin_pinned(
                lease,
                Protocol::Tcp,
                Address::V4([192, 0, 2, 1]),
                443,
                PacketAction::Redirect
            )
            .is_err());
    }

    #[test]
    fn redirect_and_pass_do_not_depend_on_modify_consent() {
        let (table, policy) = setup();
        policy.set_enabled(false);
        let flow = begin(&table, &policy, PacketAction::Redirect).unwrap();
        flow.commit(PacketAction::Redirect).unwrap();
        assert!(flow.check_delivery().is_ok());
        drop(flow);
        let flow = begin(&table, &policy, PacketAction::Pass).unwrap();
        flow.commit(PacketAction::Pass).unwrap();
        drop(flow);
        let flow = begin(&table, &policy, PacketAction::Modify).unwrap();
        assert!(flow.commit(PacketAction::Modify).is_err());
        flow.commit(PacketAction::Redirect).unwrap();
    }

    #[test]
    fn first_payload_writers_share_irreversible_action_for_tcp_and_udp() {
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            for allow_redirect in [false, true] {
                let (_, engine) = setup();
                let table = Arc::new(if allow_redirect {
                    FlowTable::new(1)
                } else {
                    FlowTable::local_only(1)
                });
                let flow = table
                    .begin(
                        engine.clone(),
                        protocol,
                        Address::Dns("example.org".into()),
                        443,
                        [1; 32],
                        PacketAction::Modify,
                    )
                    .unwrap();
                let mut upload = FirstSend::new(Some(&flow), PacketAction::Modify);
                let mut download = FirstSend::new(Some(&flow), PacketAction::Modify);
                let mut redirect = FirstSend::new(Some(&flow), PacketAction::Redirect);
                assert!(flow.check_delivery().is_err());
                // A server-first payload attempt is irreversible even if
                // the subsequent syscall fails or never completes.
                download.attempt().unwrap();
                assert_eq!(flow.actual_action().unwrap(), Some(PacketAction::Modify));
                assert_eq!(redirect.attempt(), Err(denied()));
                upload.attempt().unwrap();
                engine.set_enabled(false);
                assert_eq!(upload.attempt(), Err(denied()));
                assert_eq!(download.attempt(), Err(denied()));
                assert_eq!(redirect.attempt(), Err(denied()));
                engine.set_enabled(true);
                assert_eq!(redirect.attempt(), Err(denied()));
                drop(flow);
                let fresh = table
                    .begin(
                        engine.clone(),
                        protocol,
                        Address::Dns("example.org".into()),
                        443,
                        [1; 32],
                        PacketAction::Modify,
                    )
                    .unwrap();
                let mut fallback = FirstSend::new(Some(&fresh), PacketAction::Redirect);
                assert_eq!(fallback.attempt().is_ok(), allow_redirect);
                if allow_redirect {
                    assert_eq!(fresh.commit(PacketAction::Modify), Err(denied()));
                }
            }
        }
    }

    #[tokio::test]
    async fn direct_udp_peer_first_commits_before_delivery_and_revokes_idle_relay() {
        use tokio::{net::UdpSocket, sync::mpsc, time::timeout};
        let (table, engine) = setup();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(peer.local_addr().unwrap()).await.unwrap();
        peer.connect(socket.local_addr().unwrap()).await.unwrap();
        let flow = table
            .begin(
                engine.clone(),
                Protocol::Udp,
                Address::V4([127, 0, 0, 1]),
                peer.local_addr().unwrap().port(),
                [1; 32],
                PacketAction::Pass,
            )
            .unwrap();
        let (_upload, upload) = mpsc::channel(1);
        let (download, mut received) = mpsc::channel(1);
        let (result, ()) = timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(
                flow.guard(crate::udp_relay::Tunnel::Direct(socket).relay_guarded(
                    upload,
                    download,
                    Some(&flow),
                )),
                async {
                    assert!(flow.check_delivery().is_err());
                    peer.send(b"server-first").await.unwrap();
                    assert_eq!(received.recv().await.unwrap().as_slice(), b"server-first");
                    assert_eq!(flow.actual_action().unwrap(), Some(PacketAction::Pass));
                    assert!(flow.check_delivery().is_ok());
                    assert_eq!(flow.commit(PacketAction::Redirect), Err(denied()));
                    engine.authorize_policy(None);
                }
            )
        })
        .await
        .unwrap();
        assert_eq!(result, Err(denied()));
        assert!(flow.check_delivery().is_err());
        assert!(received.recv().await.is_none());
    }

    #[test]
    fn committed_modify_cannot_survive_a_consent_off_on_transition() {
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            for allow_redirect in [false, true] {
                let (_, engine) = setup();
                let table = Arc::new(if allow_redirect {
                    FlowTable::new(1)
                } else {
                    FlowTable::local_only(1)
                });
                let flow = table
                    .begin(
                        engine.clone(),
                        protocol,
                        Address::Dns("example.org".into()),
                        443,
                        [1; 32],
                        PacketAction::Modify,
                    )
                    .unwrap();
                let mut send = FirstSend::new(Some(&flow), PacketAction::Modify);
                send.attempt().unwrap();
                engine.set_enabled(true);
                assert!(send.attempt().is_ok(), "idempotent consent must not revoke");
                engine.set_enabled(false);
                engine.set_enabled(true);
                assert_eq!(send.attempt(), Err(denied()));
                assert_eq!(flow.check_delivery(), Err(denied()));
                assert_eq!(flow.commit(PacketAction::Modify), Err(denied()));
                assert_eq!(flow.commit(PacketAction::Redirect), Err(denied()));
                assert_eq!(flow.actual_action().unwrap(), Some(PacketAction::Modify));
                drop(flow);
                let fresh = begin(&table, &engine, PacketAction::Modify).unwrap();
                fresh.commit(PacketAction::Modify).unwrap();
            }
        }
    }

    #[tokio::test]
    async fn standalone_pending_modify_cannot_revive_after_consent_toggle() {
        let (_, engine) = setup();
        let table = Arc::new(FlowTable::local_only(1));
        let flow = begin(&table, &engine, PacketAction::Modify).unwrap();
        engine.set_enabled(false);
        engine.set_enabled(true);
        assert_eq!(flow.commit(PacketAction::Modify), Err(denied()));
        assert_eq!(
            flow.guard(async { panic!("revoked local operation polled") })
                .await,
            Err::<(), _>(denied())
        );
        assert!(flow.actual_action().unwrap().is_none());
    }

    #[tokio::test]
    async fn committed_idle_modify_detects_unobserved_consent_revocation() {
        let (table, engine) = setup();
        let flow = begin(&table, &engine, PacketAction::Modify).unwrap();
        flow.commit(PacketAction::Modify).unwrap();
        engine.set_enabled(false);
        engine.set_enabled(true);
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(2), flow.wait_revoked())
                .await
                .unwrap(),
            denied()
        );
    }

    #[tokio::test]
    async fn pending_local_modify_has_no_consent_fallback() {
        let (_, engine) = setup();
        let table = Arc::new(FlowTable::local_only(1));
        let flow = begin(&table, &engine, PacketAction::Modify).unwrap();
        engine.set_enabled(false);
        assert_eq!(
            flow.guard(async { panic!("unconsented local operation polled") })
                .await,
            Err::<(), _>(denied())
        );
        assert!(flow.actual_action().unwrap().is_none());
    }

    #[test]
    fn bounded_table_and_irreversible_commit() {
        let (table, engine) = setup();
        let flow = begin(&table, &engine, PacketAction::Modify).unwrap();
        assert!(matches!(
            begin(&table, &engine, PacketAction::Pass),
            Err(ClientError::Open(ErrorCode::ResourceLimit))
        ));
        assert_eq!(table.counts(), Some([1, 0, 0, 0]));
        assert!(flow.commit(PacketAction::Pass).is_err());
        flow.commit(PacketAction::Modify).unwrap();
        assert_eq!(table.counts(), Some([0, 0, 1, 0]));
        assert!(flow.commit(PacketAction::Redirect).is_err());
        engine.authorize_policy(None);
        assert!(flow.commit(PacketAction::Modify).is_err());
        drop(flow);
        assert_eq!(table.counts(), Some([0, 0, 0, 0]));
        assert!(begin(&table, &engine, PacketAction::Pass).is_err());
        engine.authorize_policy(Some(super::super::client_state::LocalPolicy::fixture(
            [1; 32],
        )));
        let flow = begin(&table, &engine, PacketAction::Modify).unwrap();
        flow.commit(PacketAction::Redirect).unwrap();
        assert!(flow.commit(PacketAction::Modify).is_err());
    }

    #[test]
    fn standalone_native_mapping_preserves_tuple_and_disallows_redirect() {
        use super::super::tun_ledger::{Family, Ledger, Target};
        let (_, engine) = setup();
        let table = Arc::new(FlowTable::local_only(2));
        let ledger = Ledger::new([7; 32]).unwrap();
        let (ledger, virtual_ip) = ledger.propose(Family::V4, "example.org").unwrap();
        let Target::Mapped(name) = ledger.target(virtual_ip) else {
            panic!("mapped target");
        };
        let key = FlowKey {
            source: "192.0.2.1:1234".parse().unwrap(),
            destination: std::net::SocketAddr::new(virtual_ip, 443),
            transport: super::super::packet::Transport::Tcp,
            interface: 1,
        };
        let flow = table
            .begin_native_target_pinned(
                engine.pin([1; 32]).unwrap(),
                key,
                Address::Dns(name.to_owned()),
                PacketAction::Modify,
            )
            .unwrap();
        assert_eq!(flow.identity.target, Address::Dns("example.org".into()));
        assert!(table
            .begin_native(engine.clone(), key, [1; 32], PacketAction::Pass)
            .is_err());
        assert!(flow.commit(PacketAction::Redirect).is_err());
        assert!(flow.commit(PacketAction::Pass).is_err());
        flow.commit(PacketAction::Modify).unwrap();
        engine.authorize_policy(None);
        assert!(flow.check_delivery().is_err());
        drop(flow);
        assert!(table
            .begin_native(engine, key, [1; 32], PacketAction::Redirect)
            .is_err());
    }

    #[test]
    fn diagnostic_and_production_share_exact_tuple_and_quota_not_statistics() {
        let (_, engine) = setup();
        let table = Arc::new(FlowTable::local_only(1));
        let key = FlowKey {
            source: "192.0.2.1:1234".parse().unwrap(),
            destination: "198.18.0.1:443".parse().unwrap(),
            transport: super::super::packet::Transport::Tcp,
            interface: 1,
        };
        let target = Address::Dns("example.org".into());
        let diagnostic = table
            .begin_native_diagnostic(
                engine.pin([1; 32]).unwrap(),
                key,
                target.clone(),
                PacketAction::Pass,
            )
            .unwrap();
        diagnostic.commit(PacketAction::Pass).unwrap();
        assert_eq!(table.counts(), Some([0, 0, 0, 0]));
        assert!(table
            .begin_native_target_pinned(
                engine.pin([1; 32]).unwrap(),
                key,
                target.clone(),
                PacketAction::Pass,
            )
            .is_err());
        let other = FlowKey {
            source: "192.0.2.1:1235".parse().unwrap(),
            ..key
        };
        assert!(table
            .begin_native_target_pinned(
                engine.pin([1; 32]).unwrap(),
                other,
                target.clone(),
                PacketAction::Pass,
            )
            .is_err());
        drop(diagnostic);
        let production = table
            .begin_native_target_pinned(
                engine.pin([1; 32]).unwrap(),
                key,
                target.clone(),
                PacketAction::Pass,
            )
            .unwrap();
        assert!(table
            .begin_native_diagnostic(
                engine.pin([1; 32]).unwrap(),
                key,
                target,
                PacketAction::Pass,
            )
            .is_err());
        production.commit(PacketAction::Pass).unwrap();
        assert_eq!(table.counts(), Some([0, 1, 0, 0]));
    }

    #[test]
    fn native_tuple_shares_quota_and_cannot_be_owned_twice() {
        let (table, engine) = setup();
        let key = FlowKey {
            source: "192.0.2.1:1234".parse().unwrap(),
            destination: "198.51.100.1:443".parse().unwrap(),
            transport: super::super::packet::Transport::Tcp,
            interface: 1,
        };
        let flow = table
            .begin_native(engine.clone(), key, [1; 32], PacketAction::Redirect)
            .unwrap();
        assert!(table
            .begin_native(
                engine.clone(),
                FlowKey {
                    interface: 99,
                    ..key
                },
                [1; 32],
                PacketAction::Pass
            )
            .is_err());
        assert!(begin(&table, &engine, PacketAction::Pass).is_err());
        #[cfg(any(
            target_os = "linux",
            all(target_os = "windows", target_arch = "x86_64")
        ))]
        {
            assert!(flow
                .check_native(key, [1; 32], PacketAction::Redirect)
                .is_ok());
            assert!(flow
                .check_native(key, [2; 32], PacketAction::Redirect)
                .is_err());
            assert!(flow.check_native(key, [1; 32], PacketAction::Pass).is_err());
            let mut wrong = key;
            wrong.source.set_port(1235);
            assert!(flow
                .check_native(wrong, [1; 32], PacketAction::Redirect)
                .is_err());
        }
        flow.commit(PacketAction::Redirect).unwrap();
        assert!(flow.commit(PacketAction::Pass).is_err());
        drop(flow);
        assert!(table
            .begin_native(engine, key, [1; 32], PacketAction::Redirect)
            .is_ok());
    }

    #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
    #[test]
    fn native_io_requires_exact_tuple_action_and_payload_commitment() {
        for transport in [
            super::super::packet::Transport::Tcp,
            super::super::packet::Transport::Udp,
        ] {
            let (_, engine) = setup();
            let table = Arc::new(FlowTable::local_only(1));
            let key = FlowKey {
                source: "192.0.2.1:1234".parse().unwrap(),
                destination: "198.51.100.1:443".parse().unwrap(),
                transport,
                interface: 1,
            };
            let flow = table
                .begin_native(engine.clone(), key, [1; 32], PacketAction::Modify)
                .unwrap();
            assert_eq!(
                flow.check_native_io(key, [1; 32], PacketAction::Modify, false)
                    .is_ok(),
                transport == super::super::packet::Transport::Tcp
            );
            assert_eq!(
                flow.check_native_io(key, [1; 32], PacketAction::Modify, true),
                Err(denied())
            );
            flow.commit(PacketAction::Modify).unwrap();
            assert!(flow
                .check_native_io(key, [1; 32], PacketAction::Modify, true)
                .is_ok());
            assert_eq!(
                flow.check_native_io(key, [2; 32], PacketAction::Modify, true),
                Err(denied())
            );
            assert_eq!(
                flow.check_native_io(key, [1; 32], PacketAction::Pass, true),
                Err(denied())
            );
            let mut other = key;
            other.source.set_port(1235);
            assert_eq!(
                flow.check_native_io(other, [1; 32], PacketAction::Modify, true),
                Err(denied())
            );
            engine.set_enabled(false);
            engine.set_enabled(true);
            assert_eq!(
                flow.check_native_io(key, [1; 32], PacketAction::Modify, true),
                Err(denied())
            );
            assert_eq!(
                flow.check_native_io(key, [1; 32], PacketAction::Modify, false),
                Err(denied())
            );
        }
    }

    #[test]
    fn native_committed_flow_stops_writes_on_policy_revocation() {
        let (table, engine) = setup();
        let key = FlowKey {
            source: "192.0.2.1:1234".parse().unwrap(),
            destination: "198.51.100.1:443".parse().unwrap(),
            transport: super::super::packet::Transport::Tcp,
            interface: 1,
        };
        let flow = table
            .begin_native(engine.clone(), key, [1; 32], PacketAction::Modify)
            .unwrap();
        let mut send = FirstSend::new(Some(&flow), PacketAction::Modify);
        send.attempt().unwrap();
        engine.authorize_policy(None);
        assert!(send.attempt().is_err());
        assert!(flow.commit(PacketAction::Modify).is_err());
        assert!(flow.commit(PacketAction::Redirect).is_err());
        assert!(flow.check_live(PacketAction::Modify).is_err());
    }

    #[test]
    fn retired_generation_cannot_commit_first_payload() {
        let (table, engine) = setup();
        let flow = begin(&table, &engine, PacketAction::Redirect).unwrap();
        let mut send = FirstSend::new(Some(&flow), PacketAction::Redirect);
        engine.retire();
        engine.authorize_policy(Some(super::super::client_state::LocalPolicy::fixture(
            [1; 32],
        )));
        assert_eq!(send.attempt(), Err(denied()));
        assert!(begin(&table, &engine, PacketAction::Pass).is_err());
    }

    #[tokio::test]
    async fn revoked_idle_flow_cannot_revive_after_same_digest_refresh() {
        let (table, engine) = setup();
        let flow = begin(&table, &engine, PacketAction::Redirect).unwrap();
        flow.commit(PacketAction::Redirect).unwrap();
        // An unchanged, still-current receipt does not interrupt a relay.
        engine.authorize_policy(Some(super::super::client_state::LocalPolicy::fixture(
            [1; 32],
        )));
        assert!(flow.check_delivery().is_ok());
        let (revoked, ()) = tokio::join!(
            tokio::time::timeout(std::time::Duration::from_secs(2), flow.wait_revoked()),
            async {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                engine.authorize_policy(None);
                engine.authorize_policy(Some(super::super::client_state::LocalPolicy::fixture(
                    [1; 32],
                )));
            },
        );
        assert_eq!(revoked.unwrap(), denied());
        assert_eq!(flow.check_delivery(), Err(denied()));
        drop(flow);
        let fresh = begin(&table, &engine, PacketAction::Redirect).unwrap();
        assert!(fresh.commit(PacketAction::Redirect).is_ok());
    }

    #[tokio::test]
    async fn policy_revocation_wakes_all_waiters_before_periodic_check() {
        use std::{
            future::Future,
            sync::atomic::{AtomicUsize, Ordering},
            task::{Context, Poll, Wake, Waker},
        };
        struct Counter(AtomicUsize);
        impl Wake for Counter {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let (table, engine) = setup();
        let flow = begin(&table, &engine, PacketAction::Redirect).unwrap();
        let first = Arc::new(Counter(AtomicUsize::new(0)));
        let second = Arc::new(Counter(AtomicUsize::new(0)));
        let first_waker = Waker::from(first.clone());
        let second_waker = Waker::from(second.clone());
        let mut a = Box::pin(flow.wait_revoked());
        let mut b = Box::pin(flow.guard(std::future::pending::<Result<(), ClientError>>()));
        assert!(a
            .as_mut()
            .poll(&mut Context::from_waker(&first_waker))
            .is_pending());
        assert!(b
            .as_mut()
            .poll(&mut Context::from_waker(&second_waker))
            .is_pending());
        engine.authorize_policy(None);
        engine.authorize_policy(Some(super::super::client_state::LocalPolicy::fixture(
            [1; 32],
        )));
        assert!(first.0.load(Ordering::SeqCst) > 0);
        assert!(second.0.load(Ordering::SeqCst) > 0);
        assert_eq!(
            a.as_mut().poll(&mut Context::from_waker(&first_waker)),
            Poll::Ready(denied())
        );
        assert_eq!(
            b.as_mut().poll(&mut Context::from_waker(&second_waker)),
            Poll::Ready(Err(denied()))
        );
    }

    #[tokio::test]
    async fn flow_guard_prioritizes_revoked_policy_and_committed_modify_consent() {
        let (table, engine) = setup();
        let flow = begin(&table, &engine, PacketAction::Modify).unwrap();
        engine.set_enabled(false);
        // Pending SmartTheia Modify retains its permitted pre-send fallback.
        assert_eq!(flow.guard(async { Ok(7) }).await, Ok(7));
        assert!(flow.commit(PacketAction::Modify).is_err());
        engine.set_enabled(true);
        flow.commit(PacketAction::Modify).unwrap();
        engine.set_enabled(false);
        assert_eq!(
            flow.guard(async { panic!("revoked operation polled") })
                .await,
            Err::<(), _>(denied())
        );
        drop(flow);
        let pass = begin(&table, &engine, PacketAction::Pass).unwrap();
        pass.commit(PacketAction::Pass).unwrap();
        assert_eq!(pass.guard(async { Ok(8) }).await, Ok(8));
        engine.retire();
        assert_eq!(
            pass.guard(async { panic!("retired operation polled") })
                .await,
            Err::<(), _>(denied())
        );
    }

    #[tokio::test]
    async fn flow_guard_rechecks_authorization_after_successful_operation() {
        let (table, engine) = setup();
        let flow = begin(&table, &engine, PacketAction::Modify).unwrap();
        flow.commit(PacketAction::Modify).unwrap();
        assert_eq!(
            flow.guard(async {
                engine.set_enabled(false);
                Ok(7)
            })
            .await,
            Err(denied())
        );
        drop(flow);
        let pass = begin(&table, &engine, PacketAction::Pass).unwrap();
        pass.commit(PacketAction::Pass).unwrap();
        assert_eq!(
            pass.guard(async {
                engine.retire();
                Ok(8)
            })
            .await,
            Err(denied())
        );
    }

    #[tokio::test]
    async fn guarded_bidirectional_relay_drops_both_directions_on_revocation() {
        let (table, engine) = setup();
        let flow = begin(&table, &engine, PacketAction::Redirect).unwrap();
        flow.commit(PacketAction::Redirect).unwrap();

        async fn direction(
            started: tokio::sync::oneshot::Sender<()>,
            lifetime: tokio::sync::oneshot::Sender<()>,
        ) -> Result<(), ClientError> {
            let _lifetime = lifetime;
            started.send(()).unwrap();
            std::future::pending().await
        }

        let (up_started, up_ready) = tokio::sync::oneshot::channel();
        let (down_started, down_ready) = tokio::sync::oneshot::channel();
        let (up_live, up_closed) = tokio::sync::oneshot::channel();
        let (down_live, down_closed) = tokio::sync::oneshot::channel();
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(
                flow.guard(async {
                    tokio::try_join!(
                        direction(up_started, up_live),
                        direction(down_started, down_live)
                    )
                    .map(|_| ())
                }),
                async {
                    up_ready.await.unwrap();
                    down_ready.await.unwrap();
                    engine.authorize_policy(None);
                }
            )
        })
        .await
        .unwrap();
        assert_eq!(result, Err(denied()));
        assert!(up_closed.await.is_err());
        assert!(down_closed.await.is_err());
    }

    #[tokio::test]
    async fn preflight_retirement_cancels_pending_work_and_rejects_late_success() {
        let life = FlowCancellation::default();
        let other = FlowCancellation::default();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (held, released) = tokio::sync::oneshot::channel::<()>();
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(
                life.guard(async {
                    let _held = held;
                    started.send(()).unwrap();
                    std::future::pending::<Result<(), ClientError>>().await
                }),
                async {
                    ready.await.unwrap();
                    life.retire();
                }
            )
        })
        .await
        .unwrap();
        assert_eq!(result, Err(denied()));
        assert!(released.await.is_err());
        let never = std::future::poll_fn(|_| -> std::task::Poll<Result<(), ClientError>> {
            panic!("retired work polled")
        });
        assert_eq!(life.guard(never).await, Err(denied()));
        assert!(other.live());
        assert_eq!(
            other
                .guard(async {
                    other.retire();
                    Ok(())
                })
                .await,
            Err(denied())
        );
    }

    #[tokio::test]
    async fn ingress_retirement_revokes_only_owned_flow_and_wakes_pending_relay() {
        let (table, engine) = setup_with_capacity(2);
        let flow = begin(&table, &engine, PacketAction::Redirect).unwrap();
        let sibling = begin(&table, &engine, PacketAction::Redirect).unwrap();
        flow.commit(PacketAction::Redirect).unwrap();
        sibling.commit(PacketAction::Redirect).unwrap();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(
                flow.guard(async {
                    started.send(()).unwrap();
                    std::future::pending::<Result<(), ClientError>>().await
                }),
                async {
                    ready.await.unwrap();
                    flow.retire();
                    flow.retire();
                }
            )
        })
        .await
        .unwrap();
        assert_eq!(result, Err(denied()));
        assert!(flow.check_pending().is_err());
        assert!(flow.commit(PacketAction::Redirect).is_err());
        assert!(flow.check_delivery().is_err());
        assert!(sibling.check_delivery().is_ok());
        assert_eq!(table.counts().unwrap().iter().sum::<u16>(), 2);
        // Retirement revokes authority, not ownership. The full table
        // rejects a third flow until the retired lease actually drops.
        assert!(matches!(
            begin(&table, &engine, PacketAction::Redirect),
            Err(ClientError::Open(ErrorCode::ResourceLimit))
        ));
        drop(flow);
        let replacement = begin(&table, &engine, PacketAction::Redirect).unwrap();
        assert!(replacement.check_pending().is_ok());
        assert!(sibling.check_delivery().is_ok());
        assert_eq!(table.counts().unwrap().iter().sum::<u16>(), 2);
    }

    #[test]
    fn committed_flow_loses_egress_after_retirement() {
        let (table, engine) = setup();
        let flow = begin(&table, &engine, PacketAction::Pass).unwrap();
        let mut send = FirstSend::new(Some(&flow), PacketAction::Pass);
        send.attempt().unwrap();
        engine.retire();
        assert_eq!(send.attempt(), Err(denied()));
        assert_eq!(flow.commit(PacketAction::Redirect), Err(denied()));
    }
}
