//! h3 0.0.8 transport bridge, using only TLS-established native sessions.
//! Runtime admission remains at the common H3 application boundary.
//! The worker serializes all packet/stream state. Synchronous trait calls
//! never hold the state mutex across UDP I/O. Each direction has one bounded
//! handoff slot and one waker. There is no task per stream or per datagram.
use super::{
    endpoint::{Error as NativeError, LabSession, MarkedSend, PacketGate},
    flow,
    lifecycle::ShutdownPhase,
    scheduler, send_flow,
    stream::ReceiveError,
};
use bytes::{Buf, Bytes};
use h3::{
    error::Code,
    quic::{self, ConnectionErrorIncoming as CE, StreamErrorIncoming as SE, StreamId, WriteBuf},
};
use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
use tokio::sync::{oneshot, watch, Notify};

// Include HTTP/3 framing overhead for a 64 KiB application write.
const SLOT_LIMIT: usize = 128 * 1024;
const OPEN_LIMIT: usize = crate::transport_policy::MAX_BIDI_STREAMS as usize
    + crate::transport_policy::MAX_QUIC_UNI_STREAMS as usize;
const MAX_BURST: usize = 32;
const IDLE_WAIT: Duration = Duration::from_secs(60);
const CANCEL: u64 = 0x10c;

fn internal() -> CE {
    CE::InternalError("native QUIC bridge closed".into())
}
fn connection(error: CE) -> SE {
    SE::ConnectionErrorIncoming {
        connection_error: error,
    }
}
fn invalid() -> SE {
    connection(CE::InternalError(
        "native QUIC bridge state or bound".into(),
    ))
}
fn terminated(code: u64) -> SE {
    SE::StreamTerminated { error_code: code }
}

struct Bridge {
    state: Mutex<State>,
    ready: Arc<Notify>,
}
impl std::ops::Deref for Bridge {
    type Target = Mutex<State>;
    fn deref(&self) -> &Self::Target {
        &self.state
    }
}
impl Drop for Bridge {
    fn drop(&mut self) {
        self.ready.notify_one();
    }
}
type Shared = Arc<Bridge>;
type OpenResult = Result<u64, CE>;
struct OpenRequest {
    bidi: bool,
    result: oneshot::Sender<OpenResult>,
}

#[derive(Default)]
struct StreamState {
    tx: bool,
    rx: bool,
    outgoing: Option<Bytes>,
    incoming: Option<Bytes>,
    finish: bool,
    fin_queued: bool,
    eof: bool,
    reset: Option<u64>,
    reset_sent: bool,
    peer_reset: Option<u64>,
    send_interrupted: bool,
    stop: Option<u64>,
    stop_sent: bool,
    recv_reset: Option<u64>,
    send_dropped: bool,
    recv_dropped: bool,
    send_waker: Option<Waker>,
    recv_waker: Option<Waker>,
}

impl StreamState {
    fn new(tx: bool, rx: bool) -> Self {
        Self {
            tx,
            rx,
            ..Self::default()
        }
    }

    fn peer_receive_reset(&mut self, code: u64) {
        // A completed FIN or local receive cancellation remains terminal.
        // Otherwise do not deliver a bridge-buffered partial response after
        // the driver has observed RESET_STREAM.
        if !self.eof && self.stop.is_none() {
            self.incoming = None;
            self.recv_reset = Some(code);
            self.eof = true;
        }
    }

    fn peer_stopped(&mut self, code: u64) {
        if self.reset.is_none() {
            self.peer_reset = Some(code);
            self.send_interrupted = self.outgoing.is_some();
        }
        self.outgoing = None;
        self.reset_sent = true;
    }
}

#[cfg(test)]
type RebindRequest = (
    tokio::net::UdpSocket,
    oneshot::Sender<Result<(), NativeError>>,
);

struct MigrationRequest {
    owner: crate::routing::carrier_socket::MigrationOwner,
    cancelled: Arc<Mutex<bool>>,
    reply: oneshot::Sender<Result<(), NativeError>>,
}

// Drop and final commit share the same short synchronous cancellation lock.
struct MigrationCancel(Arc<Mutex<bool>>);
impl Drop for MigrationCancel {
    fn drop(&mut self) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
    }
}

#[derive(Default)]
struct State {
    streams: BTreeMap<u64, StreamState>,
    open: VecDeque<OpenRequest>,
    accept_uni: VecDeque<u64>,
    accept_bidi: VecDeque<u64>,
    uni_waker: Option<Waker>,
    bidi_waker: Option<Waker>,
    error: Option<CE>,
    close: Option<u64>,
    cursor: Option<u64>,
    migration: Option<MigrationRequest>,
    migrating: bool,
    #[cfg(test)]
    rebind: Option<RebindRequest>,
}

fn wake(slot: &mut Option<Waker>, wakes: &mut Vec<Waker>) {
    if let Some(waker) = slot.take() {
        wakes.push(waker);
    }
}
fn notify(wakes: Vec<Waker>) {
    for waker in wakes {
        waker.wake();
    }
}

impl State {
    fn fail(&mut self, error: CE, wakes: &mut Vec<Waker>) {
        // Preserve the first terminal outcome while making cleanup
        // idempotent, including recovery from a poisoned driver lock.
        let error = self.error.get_or_insert(error).clone();
        if let Some(request) = self.migration.take() {
            let _ = request.reply.send(Err(NativeError::Closed));
        }
        #[cfg(test)]
        if let Some((_, reply)) = self.rebind.take() {
            let _ = reply.send(Err(NativeError::Scope));
        }
        for request in self.open.drain(..) {
            let _ = request.result.send(Err(error.clone()));
        }
        wake(&mut self.uni_waker, wakes);
        wake(&mut self.bidi_waker, wakes);
        self.accept_bidi.clear();
        self.accept_uni.clear();
        for stream in self.streams.values_mut() {
            wake(&mut stream.send_waker, wakes);
            wake(&mut stream.recv_waker, wakes);
        }
        // Every frontend operation observes error before lookup. Once the
        // connection is terminal there is no stream ownership to preserve.
        self.streams.clear();
    }

    fn publish_peer_terminal(&mut self, session: &LabSession, wakes: &mut Vec<Waker>) {
        if self.error.is_some() {
            return;
        }
        for (&id, stream) in &mut self.streams {
            if stream.tx && !stream.reset_sent {
                if let Some(code) = session.send_reset_code(id) {
                    stream.peer_stopped(code);
                    wake(&mut stream.send_waker, wakes);
                }
            }
            if stream.rx && !stream.eof && stream.stop.is_none() {
                if let Some(code) = session.recv_reset_code(id) {
                    stream.peer_receive_reset(code);
                    wake(&mut stream.recv_waker, wakes);
                }
            }
        }
    }

    fn discover(&mut self, session: &LabSession, wakes: &mut Vec<Waker>) {
        for id in session.peer_streams() {
            if self.streams.contains_key(&id) {
                continue;
            }
            let bidi = id & 2 == 0;
            self.streams.insert(id, StreamState::new(bidi, true));
            if bidi {
                self.accept_bidi.push_back(id);
                wake(&mut self.bidi_waker, wakes);
            } else {
                self.accept_uni.push_back(id);
                wake(&mut self.uni_waker, wakes);
            }
        }
    }
}

fn blocked(error: &NativeError) -> bool {
    matches!(
        error,
        NativeError::Send(send_flow::Error::Limit) | NativeError::Schedule(scheduler::Error::Limit)
    )
}

fn progress(
    session: &mut LabSession,
    state: &mut State,
    wakes: &mut Vec<Waker>,
    ready: &Notify,
) -> Result<(), NativeError> {
    state.discover(session, wakes);
    state.publish_peer_terminal(session, wakes);
    // Visit each queued open once: a blocked bidi must not starve uni.
    for _ in 0..state.open.len() {
        let Some(request) = state.open.pop_front() else {
            break;
        };
        if request.result.is_closed() {
            continue;
        }
        match if request.bidi {
            session.open_bidi()
        } else {
            session.open_uni()
        } {
            Ok(id) => {
                let mut stream = StreamState::new(true, request.bidi);
                if request.result.send(Ok(id)).is_err() {
                    stream.reset = Some(CANCEL);
                    stream.send_dropped = true;
                    if request.bidi {
                        stream.stop = Some(CANCEL);
                        stream.recv_dropped = true;
                    }
                }
                state.streams.insert(id, stream);
            }
            Err(NativeError::Send(send_flow::Error::Limit))
                if !session.lifetime_exhausted(request.bidi) =>
            {
                state.open.push_back(request);
            }
            Err(_) => {
                // Only exhaustion of the protocol ID space is permanent.
                let _ = request
                    .result
                    .send(Err(CE::InternalError("native stream limit".into())));
            }
        }
    }
    let mut ids: Vec<_> = state.streams.keys().copied().collect();
    if let Some(cursor) = state.cursor {
        let pivot = ids.partition_point(|id| *id <= cursor);
        ids.rotate_left(pivot);
    }
    state.cursor = ids.first().copied();
    for id in ids {
        let s = state.streams.get_mut(&id).expect("known stream");
        if s.tx && !s.reset_sent {
            if let Some(code) = s.reset {
                match session.reset_stream(id, code) {
                    Ok(()) => {
                        s.reset_sent = true;
                        s.outgoing = None;
                        wake(&mut s.send_waker, wakes);
                    }
                    Err(e) if blocked(&e) => {}
                    Err(e) => return Err(e),
                }
            } else if let Some(data) = s.outgoing.as_mut() {
                let n = data.len().min(session.send_capacity(id));
                if n != 0 {
                    match session.queue(id, &data[..n], false) {
                        Ok(()) => {
                            data.advance(n);
                            if data.is_empty() {
                                s.outgoing = None;
                                wake(&mut s.send_waker, wakes);
                            }
                        }
                        Err(e) if blocked(&e) => {}
                        Err(e) => return Err(e),
                    }
                }
            } else if s.finish && !s.fin_queued {
                match session.queue(id, &[], true) {
                    Ok(()) => {
                        s.fin_queued = true;
                        wake(&mut s.send_waker, wakes);
                    }
                    Err(e) if blocked(&e) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        if s.rx && !s.eof {
            if let Some(code) = s.stop {
                if !s.stop_sent {
                    match session.stop_sending(id, code) {
                        Ok(()) => {
                            s.stop_sent = true;
                            s.incoming = None;
                            s.eof = true;
                            wake(&mut s.recv_waker, wakes);
                        }
                        Err(e) if blocked(&e) => {}
                        Err(e) => return Err(e),
                    }
                }
            } else if s.incoming.is_none() {
                let mut data = [0; send_flow::MAX_CHUNK];
                match session.read_replenish(id, &mut data) {
                    Ok(n) => {
                        if n != 0 {
                            s.incoming = Some(Bytes::copy_from_slice(&data[..n]));
                        }
                        s.eof = session.finished(id);
                        if n != 0 || s.eof {
                            wake(&mut s.recv_waker, wakes);
                        }
                    }
                    Err(NativeError::Receive(flow::Error::Receive(ReceiveError::Reset(code)))) => {
                        s.peer_receive_reset(code);
                        wake(&mut s.recv_waker, wakes);
                    }
                    Err(e) if blocked(&e) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        if (!s.tx || s.send_dropped)
            && (!s.rx || s.recv_dropped)
            && session.retire_stream(id, s.tx, s.rx)?
        {
            state.streams.remove(&id);
            ready.notify_one();
        }
    }
    Ok(())
}

fn fail(weak: &Weak<Bridge>, error: CE) {
    if let Some(shared) = weak.upgrade() {
        let mut wakes = Vec::new();
        {
            // Terminal cleanup never resumes a possibly inconsistent
            // protocol state. Clear poison only after retiring all frontend
            // state so subsequent operations observe the terminal error.
            let mut state = shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.fail(error, &mut wakes);
            shared.state.clear_poison();
        }
        notify(wakes);
    }
}

struct DriverPacketGate<'a> {
    weak: &'a Weak<Bridge>,
    ready: &'a Notify,
}

impl PacketGate for DriverPacketGate<'_> {
    fn poll_send(
        &self,
        stream_sensitive: bool,
        attempt: &mut dyn FnMut() -> Poll<MarkedSend>,
    ) -> Poll<Option<MarkedSend>> {
        let Some(shared) = self.weak.upgrade() else {
            return Poll::Ready(None);
        };
        // Same lock as SendSide::cancel and close publication. The socket
        // poll is nonblocking; release the lock even when it returns Pending.
        let state = shared.lock().expect("bridge mutex");
        if state.error.is_some() || state.close.is_some() {
            return Poll::Ready(None);
        }
        let reset_pending = state
            .streams
            .values()
            .any(|s| s.tx && s.reset.is_some() && !s.reset_sent);
        if stream_sensitive && reset_pending {
            return Poll::Ready(None);
        }
        let stop_pending = state
            .streams
            .values()
            .any(|s| s.rx && !s.eof && s.stop.is_some() && !s.stop_sent);
        // Receive STOP does not revoke the independent send half. Allow
        // an immediately writable packet, but yield a pending socket
        // poll to the driver so either terminal half can progress.
        match attempt() {
            Poll::Pending if reset_pending || stop_pending => Poll::Ready(None),
            other => other.map(Some),
        }
    }

    fn ready(&self) -> &Notify {
        self.ready
    }

    fn migration_fence(
        &self,
        commit: &mut dyn FnMut() -> Result<(), NativeError>,
    ) -> Result<(), NativeError> {
        let shared = self.weak.upgrade().ok_or(NativeError::Closed)?;
        let state = shared.lock().map_err(|_| NativeError::Closed)?;
        if state.error.is_some() || state.close.is_some() || !state.migrating {
            return Err(NativeError::Closed);
        }
        let result = commit();
        drop(state);
        result
    }

    fn publish_peer_terminal(&self, session: &LabSession) {
        if let Some(shared) = self.weak.upgrade() {
            let mut wakes = Vec::new();
            {
                let mut state = shared.lock().expect("bridge mutex");
                state.publish_peer_terminal(session, &mut wakes);
            }
            notify(wakes);
        }
    }
}

async fn drive(mut session: LabSession, weak: Weak<Bridge>, ready: Arc<Notify>) {
    let mut burst = 0;
    loop {
        let request = weak.upgrade().and_then(|shared| {
            let mut state = shared.lock().expect("bridge mutex");
            let request = state.migration.take()?;
            if state.error.is_some() || state.close.is_some() || request.reply.is_closed() {
                let _ = request.reply.send(Err(NativeError::Closed));
                None
            } else {
                state.migrating = true;
                Some(request)
            }
        });
        if let Some(MigrationRequest {
            owner,
            cancelled,
            mut reply,
        }) = request
        {
            let gate = DriverPacketGate {
                weak: &weak,
                ready: &ready,
            };
            let result = tokio::select! {
                biased;
                _ = reply.closed() => Err(NativeError::Closed),
                result = owner.run(session.migrate_native(&gate, &cancelled)) => {
                    result.map_err(NativeError::Io).and_then(|result| result)
                }
            };
            if let Some(shared) = weak.upgrade() {
                let mut wakes = Vec::new();
                {
                    let mut state = shared.lock().expect("bridge mutex");
                    state.migrating = false;
                    if session.shutdown_phase() == ShutdownPhase::Closed {
                        state.fail(internal(), &mut wakes);
                    }
                    let _ = reply.send(result);
                }
                notify(wakes);
            }
        }
        #[cfg(test)]
        {
            // The test command runs on the sole session owner, never while
            // the frontend state mutex is held across asynchronous UDP I/O.
            let request = weak.upgrade().and_then(|shared| {
                let mut state = shared.lock().expect("bridge mutex");
                let request = state.rebind.take()?;
                if state.error.is_some() || state.close.is_some() || request.1.is_closed() {
                    let _ = request.1.send(Err(NativeError::Scope));
                    None
                } else {
                    Some(request)
                }
            });
            if let Some((socket, mut reply)) = request {
                // A cancelled command is not permission to change a live
                // path. After commit begins, dropping rebind is terminal.
                let gate = DriverPacketGate {
                    weak: &weak,
                    ready: &ready,
                };
                tokio::select! {
                    biased;
                    _ = reply.closed() => {}
                    result = session.rebind_checked(socket, Instant::now(), Some(&gate)) => {
                        let _ = reply.send(result);
                    }
                }
            }
        }
        let mut wakes = Vec::new();
        let phase = session.shutdown_phase();
        let result = if let Some(shared) = weak.upgrade() {
            let mut state = shared.lock().expect("bridge mutex");
            if phase == ShutdownPhase::Open {
                if let Some(code) = state.close.take() {
                    session.close(code, Instant::now())
                } else if state.error.is_none() {
                    progress(&mut session, &mut state, &mut wakes, &ready)
                } else {
                    Ok(())
                }
            } else {
                let error = session
                    .peer_application_close()
                    .map_or_else(internal, |error_code| CE::ApplicationClose { error_code });
                state.fail(error, &mut wakes);
                Ok(())
            }
        } else {
            // Last frontend dropped. Close the transport, keeping the route
            // until the normal shutdown timer, even without frontend state.
            if phase == ShutdownPhase::Open {
                session.close(0x100, Instant::now())
            } else {
                Ok(())
            }
        };
        notify(wakes);
        if result.is_err() {
            fail(&weak, internal());
            return;
        }
        if session.shutdown_phase() == ShutdownPhase::Closed {
            fail(&weak, internal());
            return;
        }
        let gate = DriverPacketGate {
            weak: &weak,
            ready: &ready,
        };
        let sent = match session.flush_checked(Instant::now(), Some(&gate)).await {
            Ok(sent) => sent,
            Err(_) => {
                fail(&weak, internal());
                return;
            }
        };
        if session.shutdown_phase() == ShutdownPhase::Closed {
            fail(&weak, internal());
            return;
        }
        // Bound immediate sends so a full socket cannot starve ingress or other connections.
        if sent && burst < MAX_BURST {
            burst += 1;
            continue;
        }
        let wait = if sent {
            tokio::task::yield_now().await;
            Duration::ZERO
        } else {
            session.deadline().map_or(IDLE_WAIT, |at| {
                at.saturating_duration_since(Instant::now()).min(IDLE_WAIT)
            })
        };
        burst = 0;
        if session
            .recv_with_wake(wait, Some(&ready), Some(&gate))
            .await
            .is_err()
        {
            fail(&weak, internal());
            return;
        }
    }
}

pub struct NativeConnection {
    opener: Opener,
    closed: watch::Receiver<()>,
    driver: tokio::task::AbortHandle,
}

/// Server generation owns this guard even after H3 consumes the connection.
/// Cancellation of a generation cannot leave a detached UDP session alive.
pub(crate) struct DriverGuard {
    task: tokio::task::AbortHandle,
    weak: Weak<Bridge>,
}

impl Drop for DriverGuard {
    fn drop(&mut self) {
        // Publish terminal state before aborting: pending frontends must not
        // hand out a prepared open or queue more bytes during cancellation.
        fail(&self.weak, internal());
        self.task.abort();
    }
}

// Owned by the task from before its first poll. Cancellation, normal return
// and unexpected unwind all release the frontend queues and wake waiters.
// The watch sender closes only after the terminal state has been published.
struct DriverExit {
    weak: Weak<Bridge>,
    _done: watch::Sender<()>,
}

impl Drop for DriverExit {
    fn drop(&mut self) {
        fail(&self.weak, internal());
    }
}

impl NativeConnection {
    /// Returns exporter material separately so admission remains the
    /// existing caller's responsibility. The raw fixed-key fixture cannot
    /// enter this API. The caller retains the existing admission policy.
    pub fn start(mut session: LabSession) -> Result<(Self, zeroize::Zeroizing<[u8; 32]>), CE> {
        let key = session.take_channel_binding().ok_or_else(internal)?;
        session.enable_auto_cids();
        let ready = Arc::new(Notify::new());
        let shared = Arc::new(Bridge {
            state: Mutex::new(State::default()),
            ready: ready.clone(),
        });
        let (done, closed) = watch::channel(());
        let weak = Arc::downgrade(&shared);
        let exit = DriverExit {
            weak: weak.clone(),
            _done: done,
        };
        let driver = tokio::spawn(async move {
            drive(session, weak, ready).await;
            drop(exit);
        })
        .abort_handle();
        Ok((
            Self {
                opener: Opener::new(shared),
                closed,
                driver,
            },
            key,
        ))
    }

    pub(crate) fn driver_guard(&self) -> DriverGuard {
        DriverGuard {
            task: self.driver.clone(),
            weak: Arc::downgrade(&self.opener.shared),
        }
    }

    pub(crate) fn closed_signal(&self) -> watch::Receiver<()> {
        self.closed.clone()
    }

    fn accept(&self, cx: &mut Context<'_>, bidi: bool) -> Poll<Result<u64, CE>> {
        let mut s = self.opener.shared.lock().expect("bridge mutex");
        if let Some(error) = &s.error {
            return Poll::Ready(Err(error.clone()));
        }
        let id = if bidi {
            s.accept_bidi.pop_front()
        } else {
            s.accept_uni.pop_front()
        };
        if let Some(id) = id {
            return Poll::Ready(Ok(id));
        }
        if bidi {
            s.bidi_waker = Some(cx.waker().clone());
        } else {
            s.uni_waker = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

pub struct Opener {
    shared: Shared,
    uni: Option<oneshot::Receiver<OpenResult>>,
    bidi: Option<oneshot::Receiver<OpenResult>>,
}

impl Clone for Opener {
    fn clone(&self) -> Self {
        Self::new(self.shared.clone())
    }
}

impl Drop for Opener {
    fn drop(&mut self) {
        // If a completed open was never polled by its caller, ownership
        // never reached a stream handle. Cancel that stream exactly once.
        for pending in [&mut self.uni, &mut self.bidi] {
            if let Some(mut pending) = pending.take() {
                pending.close();
                if let Ok(Ok(id)) = pending.try_recv() {
                    if let Some(s) = self
                        .shared
                        .lock()
                        .expect("bridge mutex")
                        .streams
                        .get_mut(&id)
                    {
                        s.reset = Some(CANCEL);
                        s.send_dropped = true;
                        if s.rx {
                            s.stop = Some(CANCEL);
                            s.recv_dropped = true;
                        }
                    }
                }
            }
        }
        self.shared.ready.notify_one();
    }
}

impl Opener {
    /// Explicit owner-scoped request on an already admitted carrier.
    /// No implicit topology trigger and no supplied raw socket.
    pub(crate) async fn migrate_native(&self) -> Result<(), NativeError> {
        let owner =
            crate::routing::carrier_socket::MigrationOwner::current().map_err(NativeError::Io)?;
        let cancelled = Arc::new(Mutex::new(false));
        let _cancel = MigrationCancel(cancelled.clone());
        let (reply, result) = oneshot::channel();
        {
            let mut state = self.shared.lock().map_err(|_| NativeError::Closed)?;
            if state.error.is_some()
                || state.close.is_some()
                || state.migrating
                || state.migration.is_some()
            {
                return Err(NativeError::Scope);
            }
            state.migration = Some(MigrationRequest {
                owner,
                cancelled,
                reply,
            });
        }
        self.shared.ready.notify_one();
        result.await.map_err(|_| NativeError::Closed)?
    }

    #[cfg(test)]
    pub(crate) async fn rebind_for_test(
        &self,
        socket: std::net::UdpSocket,
    ) -> Result<(), NativeError> {
        let socket = tokio::net::UdpSocket::from_std(socket).map_err(NativeError::Io)?;
        let (reply, result) = oneshot::channel();
        {
            let mut state = self.shared.lock().expect("bridge mutex");
            if state.error.is_some()
                || state.close.is_some()
                || state.rebind.is_some()
                || state.migrating
                || state.migration.is_some()
            {
                return Err(NativeError::Scope);
            }
            state.rebind = Some((socket, reply));
        }
        self.shared.ready.notify_one();
        result.await.map_err(|_| NativeError::Scope)?
    }

    fn new(shared: Shared) -> Self {
        Self {
            shared,
            uni: None,
            bidi: None,
        }
    }

    fn open(&mut self, cx: &mut Context<'_>, bidi: bool) -> Poll<Result<u64, SE>> {
        let slot = if bidi { &mut self.bidi } else { &mut self.uni };
        // A completed oneshot is not a license to hand out a stream after
        // connection close. Serialize the handoff with close publication.
        let mut state = self.shared.lock().expect("bridge mutex");
        if let Some(e) = &state.error {
            *slot = None;
            return Poll::Ready(Err(connection(e.clone())));
        }
        if slot.is_none() {
            if state.open.len() >= OPEN_LIMIT {
                // A cancelled caller must not monopolize bounded open
                // slots until the driver next runs. No stream ID exists yet.
                state.open.retain(|request| !request.result.is_closed());
                if state.open.len() >= OPEN_LIMIT {
                    return Poll::Ready(Err(invalid()));
                }
            }
            let (result, rx) = oneshot::channel();
            state.open.push_back(OpenRequest { bidi, result });
            self.shared.ready.notify_one();
            *slot = Some(rx);
        }
        match Pin::new(slot.as_mut().expect("pending open")).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                *slot = None;
                Poll::Ready(
                    result
                        .unwrap_or_else(|_| Err(internal()))
                        .map_err(connection),
                )
            }
        }
    }

    fn close_inner(&self, code: Code) {
        let mut wakes = Vec::new();
        {
            let mut state = self.shared.lock().expect("bridge mutex");
            if state.error.is_none() {
                let code = code.value();
                state.close = Some(code);
                state.fail(CE::ApplicationClose { error_code: code }, &mut wakes);
            }
        }
        self.shared.ready.notify_one();
        notify(wakes);
    }
}

impl quic::OpenStreams<Bytes> for Opener {
    type BidiStream = Bidi;
    type SendStream = SendSide;
    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bidi, SE>> {
        self.open(cx, true)
            .map(|r| r.map(|id| Bidi::new(self.shared.clone(), id)))
    }
    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<SendSide, SE>> {
        self.open(cx, false)
            .map(|r| r.map(|id| SendSide::new(self.shared.clone(), id)))
    }
    fn close(&mut self, code: Code, _: &[u8]) {
        self.close_inner(code);
    }
}

impl quic::OpenStreams<Bytes> for NativeConnection {
    type BidiStream = Bidi;
    type SendStream = SendSide;
    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bidi, SE>> {
        quic::OpenStreams::poll_open_bidi(&mut self.opener, cx)
    }
    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<SendSide, SE>> {
        quic::OpenStreams::poll_open_send(&mut self.opener, cx)
    }
    fn close(&mut self, code: Code, _: &[u8]) {
        self.opener.close_inner(code);
    }
}

impl quic::Connection<Bytes> for NativeConnection {
    type RecvStream = RecvSide;
    type OpenStreams = Opener;
    fn poll_accept_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<RecvSide, CE>> {
        self.accept(cx, false)
            .map(|r| r.map(|id| RecvSide::new(self.opener.shared.clone(), id)))
    }
    fn poll_accept_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bidi, CE>> {
        self.accept(cx, true)
            .map(|r| r.map(|id| Bidi::new(self.opener.shared.clone(), id)))
    }
    fn opener(&self) -> Opener {
        Opener::new(self.opener.shared.clone())
    }
}

pub struct SendSide {
    shared: Shared,
    id: u64,
}
impl SendSide {
    fn new(shared: Shared, id: u64) -> Self {
        Self { shared, id }
    }

    // The caller's Buf is consumed only while the bridge accepts the write.
    // STOP_SENDING, RESET or close can arrive after poll_ready but before
    // this handoff. A failed handoff must leave the unframed caller's cursor intact.
    fn put_buf(&mut self, buf: &mut impl Buf, n: usize) -> Result<(), SE> {
        let mut state = self.shared.lock().expect("bridge mutex");
        if let Some(error) = &state.error {
            return Err(connection(error.clone()));
        }
        let s = state.streams.get_mut(&self.id).ok_or_else(invalid)?;
        if let Some(code) = s.peer_reset {
            return Err(terminated(code));
        }
        if n > SLOT_LIMIT
            || n > buf.remaining()
            || s.outgoing.is_some()
            || s.finish
            || s.reset.is_some()
        {
            return Err(invalid());
        }
        if n != 0 {
            s.outgoing = Some(buf.copy_to_bytes(n));
            self.shared.ready.notify_one();
        }
        Ok(())
    }

    #[cfg(test)]
    fn put(&mut self, mut bytes: Bytes) -> Result<(), SE> {
        let n = bytes.len();
        self.put_buf(&mut bytes, n)
    }

    fn cancel(&self, code: u64, preserve_fin: bool) {
        let mut state = self.shared.lock().expect("bridge mutex");
        if let Some(s) = state.streams.get_mut(&self.id) {
            // Normal drop preserves a completed FIN. Explicit abort may
            // discard even FIN-queued data not yet acknowledged.
            if !(preserve_fin && s.fin_queued) && !s.reset_sent && s.reset.is_none() {
                s.reset = Some(code);
                s.outgoing = None;
                self.shared.ready.notify_one();
            }
        }
    }
}
impl Drop for SendSide {
    fn drop(&mut self) {
        self.cancel(CANCEL, true);
        if let Some(s) = self
            .shared
            .lock()
            .expect("bridge mutex")
            .streams
            .get_mut(&self.id)
        {
            s.send_dropped = true;
        }
        self.shared.ready.notify_one();
    }
}

impl quic::SendStream<Bytes> for SendSide {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), SE>> {
        let mut state = self.shared.lock().expect("bridge mutex");
        if let Some(error) = &state.error {
            return Poll::Ready(Err(connection(error.clone())));
        }
        let Some(s) = state.streams.get_mut(&self.id) else {
            return Poll::Ready(Err(invalid()));
        };
        // A peer may reject a request immediately after receiving its headers.
        // Do not turn a completed handoff into a failed write: H3 must be
        // able to read the response on the independent receive half.
        // New writes and unfinished handoffs still fail after STOP_SENDING.
        if let Some(code) = s.peer_reset.filter(|_| s.send_interrupted) {
            return Poll::Ready(Err(terminated(code)));
        }
        if s.reset.is_some() {
            return Poll::Ready(Err(invalid()));
        }
        if s.outgoing.is_none() {
            return Poll::Ready(Ok(()));
        }
        s.send_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), SE> {
        let mut data = data.into();
        let n = data.remaining();
        if n > SLOT_LIMIT {
            return Err(invalid());
        }
        self.put_buf(&mut data, n)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), SE>> {
        let mut state = self.shared.lock().expect("bridge mutex");
        if let Some(error) = &state.error {
            return Poll::Ready(Err(connection(error.clone())));
        }
        let Some(s) = state.streams.get_mut(&self.id) else {
            return Poll::Ready(Err(invalid()));
        };
        if let Some(code) = s.peer_reset {
            return Poll::Ready(Err(terminated(code)));
        }
        if s.reset.is_some() {
            return Poll::Ready(Err(invalid()));
        }
        if s.fin_queued {
            return Poll::Ready(Ok(()));
        }
        s.finish = true;
        self.shared.ready.notify_one();
        s.send_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn reset(&mut self, code: u64) {
        self.cancel(code, false);
    }
    fn send_id(&self) -> StreamId {
        StreamId::try_from(self.id).expect("native stream ID")
    }
}

impl quic::SendStreamUnframed<Bytes> for SendSide {
    fn poll_send<D: Buf>(&mut self, cx: &mut Context<'_>, buf: &mut D) -> Poll<Result<usize, SE>> {
        match quic::SendStream::poll_ready(self, cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let n = buf.remaining().min(send_flow::MAX_CHUNK);
                Poll::Ready(self.put_buf(buf, n).map(|_| n))
            }
        }
    }
}

pub struct RecvSide {
    shared: Shared,
    id: u64,
}
impl RecvSide {
    fn new(shared: Shared, id: u64) -> Self {
        Self { shared, id }
    }
    fn stop(&self, code: u64) {
        let mut state = self.shared.lock().expect("bridge mutex");
        if let Some(s) = state.streams.get_mut(&self.id) {
            // A final chunk may already be buffered with eof=true. Stop
            // revokes delivery of that chunk as well, but a completed receive
            // half must not generate a redundant STOP_SENDING.
            let discarded = s.incoming.take().is_some();
            if !s.eof && s.stop.is_none() {
                s.stop = Some(code);
                self.shared.ready.notify_one();
            } else if discarded {
                self.shared.ready.notify_one();
            }
        }
    }
}
impl Drop for RecvSide {
    fn drop(&mut self) {
        self.stop(CANCEL);
        if let Some(s) = self
            .shared
            .lock()
            .expect("bridge mutex")
            .streams
            .get_mut(&self.id)
        {
            s.recv_dropped = true;
        }
        self.shared.ready.notify_one();
    }
}
impl quic::RecvStream for RecvSide {
    type Buf = Bytes;
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, SE>> {
        let mut state = self.shared.lock().expect("bridge mutex");
        if let Some(error) = &state.error {
            return Poll::Ready(Err(connection(error.clone())));
        }
        let Some(s) = state.streams.get_mut(&self.id) else {
            return Poll::Ready(Err(invalid()));
        };
        if let Some(code) = s.recv_reset {
            return Poll::Ready(Err(terminated(code)));
        }
        if let Some(data) = s.incoming.take() {
            self.shared.ready.notify_one();
            return Poll::Ready(Ok(Some(data)));
        }
        if s.eof || s.stop.is_some() {
            return Poll::Ready(Ok(None));
        }
        s.recv_waker = Some(cx.waker().clone());
        Poll::Pending
    }
    fn stop_sending(&mut self, code: u64) {
        self.stop(code);
    }
    fn recv_id(&self) -> StreamId {
        StreamId::try_from(self.id).expect("native stream ID")
    }
}

pub struct Bidi {
    send: SendSide,
    recv: RecvSide,
}
impl Bidi {
    fn new(shared: Shared, id: u64) -> Self {
        Self {
            send: SendSide::new(shared.clone(), id),
            recv: RecvSide::new(shared, id),
        }
    }
}
impl quic::SendStream<Bytes> for Bidi {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), SE>> {
        quic::SendStream::poll_ready(&mut self.send, cx)
    }
    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), SE> {
        quic::SendStream::send_data(&mut self.send, data)
    }
    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), SE>> {
        quic::SendStream::poll_finish(&mut self.send, cx)
    }
    fn reset(&mut self, code: u64) {
        quic::SendStream::reset(&mut self.send, code);
    }
    fn send_id(&self) -> StreamId {
        quic::SendStream::send_id(&self.send)
    }
}
impl quic::RecvStream for Bidi {
    type Buf = Bytes;
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, SE>> {
        quic::RecvStream::poll_data(&mut self.recv, cx)
    }
    fn stop_sending(&mut self, code: u64) {
        quic::RecvStream::stop_sending(&mut self.recv, code);
    }
    fn recv_id(&self) -> StreamId {
        quic::RecvStream::recv_id(&self.recv)
    }
}
impl quic::BidiStream<Bytes> for Bidi {
    type SendStream = SendSide;
    type RecvStream = RecvSide;
    fn split(self) -> (SendSide, RecvSide) {
        (self.send, self.recv)
    }
}
impl quic::SendStreamUnframed<Bytes> for Bidi {
    fn poll_send<D: Buf>(&mut self, cx: &mut Context<'_>, buf: &mut D) -> Poll<Result<usize, SE>> {
        quic::SendStreamUnframed::poll_send(&mut self.send, cx, buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn driver_abort_wakes_waiters_and_releases_frontend_state() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::Wake;

        #[derive(Default)]
        struct Counter(AtomicUsize);
        impl Wake for Counter {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        for guarded in [false, true] {
            let shared = Arc::new(Bridge {
                state: Mutex::new(State::default()),
                ready: Arc::new(Notify::new()),
            });
            let counter = Arc::new(Counter::default());
            let waker = Waker::from(counter.clone());
            let mut cx = Context::from_waker(&waker);
            {
                let mut state = shared.lock().unwrap();
                state.streams.insert(0, StreamState::new(true, true));
                state.accept_uni.push_back(3);
                state.uni_waker = Some(waker.clone());
                state.bidi_waker = Some(waker.clone());
            }
            let mut opener = Opener::new(shared.clone());
            let mut send = SendSide::new(shared.clone(), 0);
            let mut recv = RecvSide::new(shared.clone(), 0);
            send.put(Bytes::from_static(b"pending")).unwrap();
            assert!(quic::SendStream::poll_ready(&mut send, &mut cx).is_pending());
            assert!(quic::RecvStream::poll_data(&mut recv, &mut cx).is_pending());
            assert!(opener.open(&mut cx, true).is_pending());

            let weak = Arc::downgrade(&shared);
            let (done, mut closed) = watch::channel(());
            let exit = DriverExit {
                weak: weak.clone(),
                _done: done,
            };
            let task = tokio::spawn(async move {
                std::future::pending::<()>().await;
                drop(exit);
            });
            if guarded {
                drop(DriverGuard {
                    task: task.abort_handle(),
                    weak,
                });
                assert!(shared.lock().unwrap().error.is_some());
            } else {
                task.abort();
            }
            assert!(task.await.unwrap_err().is_cancelled());
            assert!(closed.changed().await.is_err());
            assert!(counter.0.load(Ordering::Relaxed) >= 4);
            assert!(matches!(opener.open(&mut cx, true), Poll::Ready(Err(_))));
            assert!(matches!(
                quic::SendStream::poll_ready(&mut send, &mut cx),
                Poll::Ready(Err(_))
            ));
            assert!(matches!(
                quic::RecvStream::poll_data(&mut recv, &mut cx),
                Poll::Ready(Err(_))
            ));
            let state = shared.lock().unwrap();
            assert!(state.error.is_some());
            assert!(state.open.is_empty());
            assert!(state.streams.is_empty());
            assert!(state.accept_uni.is_empty());
            assert!(state.accept_bidi.is_empty());
        }
    }

    #[test]
    fn terminal_cleanup_recovers_poison_without_overwriting_first_error() {
        let shared = Arc::new(Bridge {
            state: Mutex::new(State::default()),
            ready: Arc::new(Notify::new()),
        });
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut state = shared.lock().unwrap();
            state.error = Some(CE::ApplicationClose { error_code: 0x100 });
            state.streams.insert(0, StreamState::new(true, true));
            panic!("fixture: driver unwound during terminal publication");
        }));
        assert!(result.is_err());
        assert!(shared.state.is_poisoned());

        fail(&Arc::downgrade(&shared), internal());
        let state = shared.lock().unwrap();
        assert!(matches!(
            state.error,
            Some(CE::ApplicationClose { error_code: 0x100 })
        ));
        assert!(state.streams.is_empty());
    }

    #[test]
    fn connection_close_is_committed_before_critical_stream_destructors() {
        let shared = Arc::new(Bridge {
            state: Mutex::new(State::default()),
            ready: Arc::new(Notify::new()),
        });
        // Locally initiated control/QPACK send stream and remote receive
        // stream. Neither has a FIN: their lifetime is the connection.
        {
            let mut state = shared.lock().unwrap();
            state.streams.insert(2, StreamState::new(true, false));
            state.streams.insert(3, StreamState::new(false, true));
        }
        let opener = Opener::new(shared.clone());
        let send = SendSide::new(shared.clone(), 2);
        let recv = RecvSide::new(shared.clone(), 3);
        opener.close_inner(Code::H3_NO_ERROR);
        drop(send);
        drop(recv);
        // The worker prioritizes state.close over stream progress, and
        // State::fail prevents progress even after that close is consumed.
        let mut state = shared.lock().unwrap();
        assert_eq!(state.close.take(), Some(0x100));
        assert!(matches!(
            state.error,
            Some(CE::ApplicationClose { error_code: 0x100 })
        ));
        drop(state);
        // A later destructor must never replace a previously committed close.
        opener.close_inner(Code::H3_INTERNAL_ERROR);
        assert!(shared.lock().unwrap().close.is_none());
    }

    #[test]
    fn cancelled_open_churn_keeps_queue_bounded_without_allocating_streams() {
        let shared = Arc::new(Bridge {
            state: Mutex::new(State::default()),
            ready: Arc::new(Notify::new()),
        });
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..OPEN_LIMIT * 4 {
            let mut opener = Opener::new(shared.clone());
            assert!(opener.open(&mut cx, true).is_pending());
            drop(opener);
            let state = shared.lock().unwrap();
            assert!(state.open.len() <= OPEN_LIMIT);
            assert!(state.streams.is_empty());
        }
        let mut live = Opener::new(shared.clone());
        assert!(live.open(&mut cx, true).is_pending());
        assert_eq!(
            shared
                .lock()
                .unwrap()
                .open
                .iter()
                .filter(|r| !r.result.is_closed())
                .count(),
            1
        );
    }

    #[test]
    fn selected_packet_gate_never_polls_socket_after_published_reset() {
        let shared = Arc::new(Bridge {
            state: Mutex::new(State::default()),
            ready: Arc::new(Notify::new()),
        });
        shared
            .lock()
            .unwrap()
            .streams
            .insert(0, StreamState::new(true, true));
        let weak = Arc::downgrade(&shared);
        let gate = DriverPacketGate {
            weak: &weak,
            ready: &shared.ready,
        };
        let mut polls = 0;
        assert!(gate
            .poll_send(true, &mut || {
                polls += 1;
                Poll::Pending
            })
            .is_pending());
        let mut send = SendSide::new(shared.clone(), 0);
        quic::SendStream::reset(&mut send, CANCEL);
        assert!(matches!(
            gate.poll_send(true, &mut || {
                polls += 1;
                Poll::Pending
            }),
            Poll::Ready(None)
        ));
        assert_eq!(polls, 1);
        // A ready control can commit even while a stream RESET is pending.
        assert!(matches!(
            gate.poll_send(false, &mut || Poll::Ready(Ok((
                1,
                super::super::ecn::Mark::NotEct
            )))),
            Poll::Ready(Some(Ok((1, _))))
        ));
        // A blocked control must yield so RESET can be processed.
        assert!(matches!(
            gate.poll_send(false, &mut || Poll::Pending),
            Poll::Ready(None)
        ));
        shared
            .lock()
            .unwrap()
            .streams
            .get_mut(&0)
            .unwrap()
            .reset_sent = true;
        assert!(gate.poll_send(true, &mut || Poll::Pending).is_pending());
    }

    #[test]
    fn receive_stop_yields_pending_socket_without_revoking_send_half() {
        let shared = Arc::new(Bridge {
            state: Mutex::new(State::default()),
            ready: Arc::new(Notify::new()),
        });
        shared
            .lock()
            .unwrap()
            .streams
            .insert(0, StreamState::new(true, true));
        let weak = Arc::downgrade(&shared);
        let gate = DriverPacketGate {
            weak: &weak,
            ready: &shared.ready,
        };
        let recv = RecvSide::new(shared.clone(), 0);
        recv.stop(CANCEL);
        for stream_sensitive in [false, true] {
            assert!(matches!(
                gate.poll_send(stream_sensitive, &mut || Poll::Pending),
                Poll::Ready(None)
            ));
            assert!(matches!(
                gate.poll_send(stream_sensitive, &mut || Poll::Ready(Ok((
                    1,
                    super::super::ecn::Mark::NotEct
                )))),
                Poll::Ready(Some(Ok((1, _))))
            ));
        }
        let state = shared.lock().unwrap();
        assert!(state.streams[&0].reset.is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connection_close_fences_pending_control_socket_poll() {
        use super::super::{endpoint::guarded_packet_send, listener::SessionIo};
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = receiver.local_addr().unwrap();
        let socket = SessionIo::from(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let shared = Arc::new(Bridge {
            state: Mutex::new(State::default()),
            ready: Arc::new(Notify::new()),
        });
        let weak = Arc::downgrade(&shared);
        let gate = DriverPacketGate {
            weak: &weak,
            ready: &shared.ready,
        };
        let entered = Notify::new();
        let release = Notify::new();
        let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                guarded_packet_send(
                    async {
                        entered.notify_one();
                        release.notified().await;
                        socket.send_marked(b"control", target, false).await
                    },
                    Some(&gate),
                    false,
                ),
                async {
                    entered.notified().await;
                    Opener::new(shared.clone()).close_inner(Code::H3_NO_ERROR);
                    release.notify_one();
                }
            )
        })
        .await
        .unwrap();
        assert!(result.is_none());
        let mut bytes = [0; 32];
        assert!(
            tokio::time::timeout(Duration::from_millis(40), receiver.recv_from(&mut bytes))
                .await
                .is_err()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn native_udp_send_is_suppressed_after_reset_or_connection_close() {
        use super::super::{endpoint::guarded_packet_send, listener::SessionIo};

        for close in [false, true] {
            let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target = receiver.local_addr().unwrap();
            let socket = SessionIo::from(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let shared = Arc::new(Bridge {
                state: Mutex::new(State::default()),
                ready: Arc::new(Notify::new()),
            });
            shared
                .lock()
                .unwrap()
                .streams
                .insert(0, StreamState::new(true, true));
            let weak = Arc::downgrade(&shared);
            let gate = DriverPacketGate {
                weak: &weak,
                ready: &shared.ready,
            };
            // Establish that the actual native socket and destination work.
            let baseline = guarded_packet_send(
                socket.send_marked(b"committed", target, false),
                Some(&gate),
                true,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(baseline.0, 9);
            let mut received = [0; 32];
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut received))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&received[..n], b"committed");

            // Model a selected packet whose socket future has not yet been
            // allowed to enter the syscall. Publish terminal state from an
            // independent task, then release the pending future.
            let selected = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let cancel = {
                let shared = shared.clone();
                let selected = selected.clone();
                let release = release.clone();
                tokio::spawn(async move {
                    selected.notified().await;
                    if close {
                        Opener::new(shared.clone()).close_inner(Code::H3_NO_ERROR);
                    } else {
                        let mut send = SendSide::new(shared.clone(), 0);
                        quic::SendStream::reset(&mut send, CANCEL);
                    }
                    release.notify_one();
                })
            };
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                guarded_packet_send(
                    async {
                        selected.notify_one();
                        release.notified().await;
                        socket.send_marked(b"cancelled", target, false).await
                    },
                    Some(&gate),
                    true,
                ),
            )
            .await
            .unwrap();
            cancel.await.unwrap();
            assert!(result.is_none());
            assert!(tokio::time::timeout(
                Duration::from_millis(40),
                receiver.recv_from(&mut received),
            )
            .await
            .is_err());
        }
    }

    #[test]
    fn completed_open_cannot_escape_after_connection_close() {
        let shared = Arc::new(Bridge {
            state: Mutex::new(State::default()),
            ready: Arc::new(Notify::new()),
        });
        let mut opener = Opener::new(shared.clone());
        let (reply, result) = oneshot::channel();
        reply.send(Ok(0)).unwrap();
        opener.bidi = Some(result);
        shared
            .lock()
            .unwrap()
            .streams
            .insert(0, StreamState::new(true, true));
        opener.close_inner(Code::H3_NO_ERROR);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(opener.open(&mut cx, true), Poll::Ready(Err(_))));
        assert!(opener.bidi.is_none());
        let state = shared.lock().unwrap();
        assert!(state.streams.is_empty());
        assert!(state.open.is_empty());
    }

    #[test]
    fn explicit_abort_can_reset_fin_queued_while_normal_drop_preserves_fin() {
        for explicit in [false, true] {
            let shared = Arc::new(Bridge {
                state: Mutex::new(State::default()),
                ready: Arc::new(Notify::new()),
            });
            let mut stream = StreamState::new(true, true);
            stream.finish = true;
            stream.fin_queued = true;
            shared.lock().unwrap().streams.insert(0, stream);
            let mut send = SendSide::new(shared.clone(), 0);
            if explicit {
                quic::SendStream::reset(&mut send, CANCEL);
            }
            drop(send);
            let state = shared.lock().unwrap();
            let stream = state.streams.get(&0).unwrap();
            assert_eq!(stream.reset, explicit.then_some(CANCEL));
            assert!(stream.fin_queued && stream.send_dropped);
            assert!(!stream.recv_dropped);
        }
    }

    #[test]
    fn cancelled_h3_send_discards_bridge_bytes_without_fin_or_recv_teardown() {
        let shared = Arc::new(Bridge {
            state: Mutex::new(State::default()),
            ready: Arc::new(Notify::new()),
        });
        shared
            .lock()
            .unwrap()
            .streams
            .insert(0, StreamState::new(true, true));
        let mut send = SendSide::new(shared.clone(), 0);
        let mut recv = RecvSide::new(shared.clone(), 0);
        let mut cx = Context::from_waker(Waker::noop());
        send.put(Bytes::from_static(b"pending frame")).unwrap();
        assert!(quic::SendStream::poll_ready(&mut send, &mut cx).is_pending());
        drop(send);
        {
            let mut state = shared.lock().unwrap();
            let stream = state.streams.get_mut(&0).unwrap();
            assert!(stream.outgoing.is_none());
            assert_eq!(stream.reset, Some(CANCEL));
            assert!(!stream.finish && !stream.fin_queued);
            assert!(stream.send_dropped && !stream.recv_dropped);
            stream.incoming = Some(Bytes::from_static(b"response"));
        }
        assert!(matches!(
            quic::RecvStream::poll_data(&mut recv, &mut cx),
            Poll::Ready(Ok(Some(bytes))) if bytes == Bytes::from_static(b"response")
        ));
        drop(recv);
        let state = shared.lock().unwrap();
        let stream = state.streams.get(&0).unwrap();
        assert_eq!(stream.stop, Some(CANCEL));
        assert!(stream.recv_dropped);
    }

    #[test]
    fn rejected_unframed_handoff_preserves_caller_cursor() {
        for terminal in 0..3 {
            let shared = Arc::new(Bridge {
                state: Mutex::new(State::default()),
                ready: Arc::new(Notify::new()),
            });
            shared
                .lock()
                .unwrap()
                .streams
                .insert(0, StreamState::new(true, true));
            let mut send = SendSide::new(shared.clone(), 0);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(
                quic::SendStream::poll_ready(&mut send, &mut cx),
                Poll::Ready(Ok(()))
            ));
            // Publish terminal state between readiness and the final handoff.
            match terminal {
                0 => shared
                    .lock()
                    .unwrap()
                    .streams
                    .get_mut(&0)
                    .unwrap()
                    .peer_stopped(CANCEL),
                1 => quic::SendStream::reset(&mut send, CANCEL),
                _ => Opener::new(shared.clone()).close_inner(Code::H3_NO_ERROR),
            }
            let mut payload = Bytes::from_static(b"uncommitted");
            let n = payload.len();
            assert!(send.put_buf(&mut payload, n).is_err());
            assert_eq!(payload, Bytes::from_static(b"uncommitted"));
        }
    }

    #[tokio::test]
    async fn authenticated_peer_terminals_revoke_bridge_handoffs_before_next_progress() {
        use super::super::{key_material::initial_pair, packet::Writer, wire::Version};
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = socket.local_addr().unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let keys = initial_pair(Version::V1, &[7; 8], false).unwrap();
        let peer_keys = initial_pair(Version::V1, &[7; 8], true).unwrap();
        let mut session = LabSession::connect(
            socket,
            peer.local_addr().unwrap(),
            false,
            [1; 8],
            [2; 8],
            keys,
        )
        .await
        .unwrap();
        let receive_id = session.open_bidi().unwrap();
        let send_id = session.open_bidi().unwrap();
        assert_eq!((receive_id, send_id), (0, 4));
        let shared = Arc::new(Bridge {
            state: Mutex::new(State::default()),
            ready: Arc::new(Notify::new()),
        });
        {
            let mut state = shared.lock().unwrap();
            let mut receive = StreamState::new(true, true);
            receive.incoming = Some(Bytes::from_static(b"response"));
            state.streams.insert(receive_id, receive);
            let mut send = StreamState::new(true, true);
            send.outgoing = Some(Bytes::from_static(b"uncommitted"));
            send.incoming = Some(Bytes::from_static(b"independent"));
            state.streams.insert(send_id, send);
        }
        let weak = Arc::downgrade(&shared);
        let gate = DriverPacketGate {
            weak: &weak,
            ready: &shared.ready,
        };
        let mut writer = Writer::new(peer_keys.local);
        let mut header = vec![0x43];
        header.extend_from_slice(&[1; 8]);
        header.extend_from_slice(&[0; 4]);
        let (_, packet) = writer.seal(&header, &[4, 0, 17, 8, 5, 4, 18]).unwrap();
        peer.send_to(&packet, local).await.unwrap();
        assert!(session
            .recv_with_wake(Duration::from_secs(1), None, Some(&gate))
            .await
            .unwrap());
        // Do not call progress: publication belongs to the authenticated
        // receive boundary, not the next driver iteration.
        let mut recv = RecvSide::new(shared.clone(), receive_id);
        let mut unaffected_send = SendSide::new(shared.clone(), receive_id);
        let mut send = SendSide::new(shared.clone(), send_id);
        let mut unaffected_recv = RecvSide::new(shared.clone(), send_id);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            quic::RecvStream::poll_data(&mut recv, &mut cx),
            Poll::Ready(Err(SE::StreamTerminated { error_code: 17 }))
        ));
        unaffected_send
            .put(Bytes::from_static(b"independent upload"))
            .unwrap();
        let mut data = Bytes::from_static(b"must remain");
        let len = data.len();
        assert!(send.put_buf(&mut data, len).is_err());
        assert_eq!(data, Bytes::from_static(b"must remain"));
        assert!(matches!(
            quic::RecvStream::poll_data(&mut unaffected_recv, &mut cx),
            Poll::Ready(Ok(Some(bytes))) if bytes == Bytes::from_static(b"independent")
        ));
        let state = shared.lock().unwrap();
        assert!(state.streams[&send_id].outgoing.is_none());
        assert!(state.streams[&receive_id].incoming.is_none());
    }

    #[test]
    fn peer_receive_reset_revokes_buffered_partial_response_only() {
        for complete in [false, true] {
            let shared = Arc::new(Bridge {
                state: Mutex::new(State::default()),
                ready: Arc::new(Notify::new()),
            });
            let mut stream = StreamState::new(true, true);
            stream.eof = complete;
            stream.incoming = Some(Bytes::from_static(b"response"));
            stream.peer_receive_reset(CANCEL);
            shared.lock().unwrap().streams.insert(0, stream);
            let mut recv = RecvSide::new(shared.clone(), 0);
            let mut send = SendSide::new(shared.clone(), 0);
            let mut cx = Context::from_waker(Waker::noop());
            if complete {
                assert!(matches!(
                    quic::RecvStream::poll_data(&mut recv, &mut cx),
                    Poll::Ready(Ok(Some(bytes))) if bytes == Bytes::from_static(b"response")
                ));
            } else {
                assert!(matches!(
                    quic::RecvStream::poll_data(&mut recv, &mut cx),
                    Poll::Ready(Err(SE::StreamTerminated { error_code: CANCEL }))
                ));
                assert!(shared.lock().unwrap().streams[&0].incoming.is_none());
            }
            send.put(Bytes::from_static(b"independent upload")).unwrap();
        }
    }

    #[test]
    fn explicit_receive_stop_discards_buffered_final_chunk_without_resetting_send() {
        let shared = Arc::new(Bridge {
            state: Mutex::new(State::default()),
            ready: Arc::new(Notify::new()),
        });
        let mut stream = StreamState::new(true, true);
        stream.eof = true;
        stream.incoming = Some(Bytes::from_static(b"final"));
        shared.lock().unwrap().streams.insert(0, stream);
        let mut recv = RecvSide::new(shared.clone(), 0);
        let mut send = SendSide::new(shared.clone(), 0);
        quic::RecvStream::stop_sending(&mut recv, CANCEL);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            quic::RecvStream::poll_data(&mut recv, &mut cx),
            Poll::Ready(Ok(None))
        ));
        send.put(Bytes::from_static(b"independent send")).unwrap();
        let state = shared.lock().unwrap();
        let stream = state.streams.get(&0).unwrap();
        assert!(stream.incoming.is_none());
        assert!(stream.stop.is_none());
        assert!(stream.reset.is_none());
    }

    #[test]
    fn peer_stop_preserves_completed_handoff_and_rejects_interrupted_write() {
        for handed_off in [false, true] {
            let shared = Arc::new(Bridge {
                state: Mutex::new(State::default()),
                ready: Arc::new(Notify::new()),
            });
            shared
                .lock()
                .unwrap()
                .streams
                .insert(0, StreamState::new(true, true));
            let mut send = SendSide::new(shared.clone(), 0);
            let mut recv = RecvSide::new(shared.clone(), 0);
            let mut cx = Context::from_waker(Waker::noop());
            send.put(Bytes::from_static(b"headers")).unwrap();
            assert!(quic::SendStream::poll_ready(&mut send, &mut cx).is_pending());

            {
                let mut state = shared.lock().unwrap();
                let stream = state.streams.get_mut(&0).unwrap();
                if handed_off {
                    stream.outgoing = None;
                }
                stream.peer_stopped(CANCEL);
                stream.incoming = Some(Bytes::from_static(b"response"));
                stream.eof = true;
            }

            let ready = quic::SendStream::poll_ready(&mut send, &mut cx);
            if handed_off {
                assert!(matches!(ready, Poll::Ready(Ok(()))));
            } else {
                assert!(matches!(
                    ready,
                    Poll::Ready(Err(SE::StreamTerminated { error_code: CANCEL }))
                ));
            }
            assert!(matches!(
                send.put(Bytes::from_static(b"body")),
                Err(SE::StreamTerminated { error_code: CANCEL })
            ));
            assert!(matches!(
                quic::SendStream::poll_finish(&mut send, &mut cx),
                Poll::Ready(Err(SE::StreamTerminated { error_code: CANCEL }))
            ));
            assert!(matches!(
                quic::RecvStream::poll_data(&mut recv, &mut cx),
                Poll::Ready(Ok(Some(bytes))) if bytes == Bytes::from_static(b"response")
            ));
            assert!(matches!(
                quic::RecvStream::poll_data(&mut recv, &mut cx),
                Poll::Ready(Ok(None))
            ));
        }
    }
}
