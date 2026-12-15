//! One client session/relay state machine for H2 and H3. HTTP stream
//! creation, framing I/O and authenticated transport remain in adapters.
use crate::{
    diagnostics::{self, Level, Value},
    net::error::{endpoint_unavailable, error_kind, ClientError},
    protocol::{self, Direction, Frame, Session},
    routing::{
        flow::{FirstSend, FlowLease},
        PacketAction,
    },
    split_http::{AutoMode, HelloOutcome},
};
use std::{
    future::Future,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc,
    time::timeout,
};

pub(crate) const OPEN_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// The verified carrier owns its background HTTP driver. Dropping the
/// last carrier lease must cancel the task, never detach it.
pub(crate) struct Driver(tokio::task::JoinHandle<()>);

impl Driver {
    pub(crate) fn spawn(task: impl Future<Output = ()> + Send + 'static) -> Self {
        Self(tokio::spawn(task))
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.0.is_finished()
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone, Copy)]
pub(crate) enum CarrierKind {
    H2,
    H3,
}
impl CarrierKind {
    fn h3(self) -> bool {
        matches!(self, Self::H3)
    }
    fn component(self) -> &'static str {
        match self {
            Self::H2 => "client.h2",
            Self::H3 => "client.h3",
        }
    }
    fn event(self, level: Level, event: &'static str, fields: &[(&'static str, Value)]) {
        diagnostics::emit(level, self.component(), event, fields, file!(), line!());
    }
}

/// HTTP admission may wait for stream credit; OPEN follows verified HELLO_ACK.
/// Both adapters must recheck the same carrier contract at each handoff.
#[derive(Clone, Copy)]
pub(crate) enum Handoff {
    HttpAdmission,
    Open,
}

pub(crate) fn validate_handoff<C>(
    kind: CarrierKind,
    operation: u64,
    lease: &crate::connection_pool::Lease<C>,
    expected_scope: Option<crate::network_scope::Scope>,
    observed_scope: Option<crate::network_scope::Scope>,
    driver_finished: bool,
    handoff: Handoff,
) -> Result<(), ClientError> {
    if expected_scope.is_some() && expected_scope != observed_scope {
        kind.event(
            Level::Warn,
            match handoff {
                Handoff::HttpAdmission => "scope_changed_before_http_admission",
                Handoff::Open => "scope_changed_before_open",
            },
            &[("op", Value::Count(operation))],
        );
        lease.retire();
        return Err(ClientError::Io);
    }
    let transport_error = match kind {
        CarrierKind::H2 => ClientError::Http2,
        CarrierKind::H3 => ClientError::Http3,
    };
    if driver_finished {
        lease.retire();
        return Err(transport_error);
    }
    if !lease.accepting_new_streams() {
        lease.retire();
        return Err(match handoff {
            Handoff::HttpAdmission => transport_error,
            Handoff::Open => ClientError::Io,
        });
    }
    Ok(())
}

/// Retry evidence is per attempt, not a generic HTTP transport error.
/// Another lease may publish a genuine graceful refusal while this attempt
/// is waiting for its first request or the second split leg. Only a
/// pre-HELLO handoff can inherit that evidence. An explicit remote refusal
/// of this attempt is still handled independently.
#[derive(Default)]
pub(crate) struct DrainEvidence(AtomicBool);

impl DrainEvidence {
    pub(crate) fn remote<C>(&self, lease: &crate::connection_pool::Lease<C>) {
        lease.retire_graceful();
        self.0.store(true, Ordering::Release);
    }

    pub(crate) fn before_hello<C>(
        &self,
        lease: &crate::connection_pool::Lease<C>,
        result: Result<(), ClientError>,
    ) -> Result<(), ClientError> {
        if matches!(result, Err(ClientError::Http2 | ClientError::Http3))
            && lease.gracefully_retired()
        {
            self.0.store(true, Ordering::Release);
        }
        result
    }

    pub(crate) fn finish<T>(
        &self,
        result: Result<T, ClientError>,
        stage: &mut HelloOutcome,
    ) -> Result<T, ClientError> {
        if *stage == HelloOutcome::Pending
            && matches!(&result, Err(ClientError::Http2 | ClientError::Http3))
            && self.0.load(Ordering::Acquire)
        {
            *stage = HelloOutcome::Draining;
        }
        result
    }
}

/// HTTP stream admission itself may suspend for credit or QPACK writes.
/// Recheck before every resumed poll, preserving the actual remote error
/// classification. After success the adapter owns the stream/HTTP status;
/// do not discard an explicit denial via a post-success check here.
pub(crate) async fn admission_wait<T, E>(
    operation: impl Future<Output = Result<T, E>>,
    check: &(dyn Fn() -> Result<(), ClientError> + Sync),
    mut map_error: impl FnMut(E) -> ClientError,
) -> Result<T, ClientError> {
    tokio::pin!(operation);
    std::future::poll_fn(|cx| {
        if let Err(error) = check() {
            return std::task::Poll::Ready(Err(error));
        }
        operation
            .as_mut()
            .poll(cx)
            .map(|result| result.map_err(&mut map_error))
    })
    .await
}

pub(crate) trait OpenAdapter: Sync {
    type Tunnel: Send;
    const KIND: CarrierKind;
    fn explicit_stream_up(&self) -> bool;
    fn automatic_mode(&self) -> Option<&AutoMode>;
    fn open_attempt<'a>(
        &'a self,
        open: &'a Frame,
        digest: [u8; 32],
        operation: u64,
        stream_up: bool,
        stage: &'a mut HelloOutcome,
    ) -> impl Future<Output = Result<Self::Tunnel, ClientError>> + Send + 'a;
}

pub(crate) async fn open<A: OpenAdapter>(
    adapter: &A,
    frame: Frame,
    digest: [u8; 32],
) -> Result<A::Tunnel, ClientError> {
    let operation = diagnostics::next_id();
    A::KIND.event(
        Level::Debug,
        "open_begin",
        &[("op", Value::Count(operation))],
    );
    protocol::encode(&frame).map_err(|_| ClientError::Configuration)?;
    let result = timeout(
        OPEN_TIMEOUT,
        open_selected(adapter, &frame, digest, operation),
    )
    .await
    .map_err(|_| ClientError::Timeout)
    .and_then(|result| result);
    match &result {
        Ok(_) => A::KIND.event(
            Level::Debug,
            "open_confirmed",
            &[("op", Value::Count(operation))],
        ),
        Err(error) => A::KIND.event(
            Level::Warn,
            "open_failed",
            &[
                ("op", Value::Count(operation)),
                ("reason", Value::Label(error_kind(error))),
            ],
        ),
    }
    result
}

/// A prior admitted carrier is no longer negative availability evidence.
/// An interrupted retry must not authorize H3->H2 fallback.
fn retry_result<T>(kind: CarrierKind, result: Result<T, ClientError>) -> Result<T, ClientError> {
    match result {
        Err(error) if kind.h3() && endpoint_unavailable(error).is_some() => {
            Err(ClientError::Timeout)
        }
        other => other,
    }
}

async fn open_selected<A: OpenAdapter>(
    adapter: &A,
    open: &Frame,
    digest: [u8; 32],
    operation: u64,
) -> Result<A::Tunnel, ClientError> {
    let mut stage = HelloOutcome::Pending;
    let Some(mode) = adapter.automatic_mode() else {
        return open_mode(
            adapter,
            open,
            digest,
            operation,
            adapter.explicit_stream_up(),
            &mut stage,
        )
        .await;
    };
    let ticket = mode.select()?;
    let stream_up = ticket.stream_up;
    let result = open_mode(adapter, open, digest, operation, stream_up, &mut stage).await;
    if !mode.after_attempt(ticket, stream_up, stage)? {
        return result;
    }
    // The failed admitted session has been dropped, before any OPEN.
    A::KIND.event(Level::Debug, "xhttp_pre_open_stream_up_retry", &[]);
    let mut stage = HelloOutcome::Pending;
    let result = open_mode(adapter, open, digest, operation, true, &mut stage).await;
    mode.after_attempt(ticket, true, stage)?;
    retry_result(A::KIND, result)
}

/// One retry only for explicit graceful drain before HELLO/OPEN.
async fn open_mode<A: OpenAdapter>(
    adapter: &A,
    open: &Frame,
    digest: [u8; 32],
    operation: u64,
    stream_up: bool,
    stage: &mut HelloOutcome,
) -> Result<A::Tunnel, ClientError> {
    let result = adapter
        .open_attempt(open, digest, operation, stream_up, stage)
        .await;
    if *stage != HelloOutcome::Draining {
        return result;
    }
    *stage = HelloOutcome::Pending;
    let result = adapter
        .open_attempt(open, digest, operation, stream_up, stage)
        .await;
    retry_result(A::KIND, result)
}

pub(crate) trait FrameWriter: Send {
    /// Write one complete frame with the carrier's flow control and deadline.
    fn send<'a>(
        &'a mut self,
        frame: &'a Frame,
    ) -> impl Future<Output = Result<(), ClientError>> + Send + 'a;
    fn send_checked<'a>(
        &'a mut self,
        frame: &'a Frame,
        check: &'a (dyn Fn() -> Result<(), ClientError> + Sync),
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), ClientError>> + Send + 'a>> {
        Box::pin(crate::relay_liveness::checked_future(
            self.send(frame),
            check,
        ))
    }
    /// Write FIN and finish the HTTP request body, preserving end semantics.
    fn finish(&mut self) -> impl Future<Output = Result<(), ClientError>> + Send;
    fn finish_checked<'a>(
        &'a mut self,
        check: &'a (dyn Fn() -> Result<(), ClientError> + Sync),
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<(), ClientError>> + Send + 'a>> {
        Box::pin(crate::relay_liveness::checked_future(self.finish(), check))
    }
    /// Never append a FIN to an interrupted frame. H3 drops its request.
    fn abort(&mut self) {}
}
pub(crate) trait FrameReader: Send {
    fn next(&mut self) -> impl Future<Output = Result<Option<Frame>, ClientError>> + Send;

    /// Only a live, empty decoder can supply evidence of HELLO silence.
    fn hello_silent(&self) -> bool {
        false
    }
}

pub(crate) fn begin_hello() -> Result<(Session, Frame), ClientError> {
    let mut state = Session::new(crate::protocol::Role::Client);
    let hello = Frame::Hello {
        version: protocol::VERSION,
        capabilities: protocol::CAP_PADDING,
    };
    state
        .apply(Direction::Send, &hello)
        .map_err(|_| ClientError::Protocol)?;
    Ok((state, hello))
}

pub(crate) struct Handshake {
    pub kind: CarrierKind,
    pub operation: u64,
    pub auto_stream_one: bool,
}

impl Handshake {
    pub(crate) async fn acknowledge(
        &self,
        state: &mut Session,
        reader: &mut impl FrameReader,
        writer: &mut impl FrameWriter,
        padding: &crate::descriptor::Padding,
        stage: &mut HelloOutcome,
    ) -> Result<(), ClientError> {
        let ack = if self.auto_stream_one {
            match timeout(crate::split_http::HELLO_ACK_TIMEOUT, reader.next()).await {
                Ok(result) => result?,
                Err(_) => {
                    if reader.hello_silent() {
                        *stage = HelloOutcome::Silent;
                    }
                    return Err(ClientError::Timeout);
                }
            }
        } else {
            reader.next().await?
        }
        .ok_or(ClientError::Protocol)?;
        state
            .apply(Direction::Receive, &ack)
            .map_err(|_| ClientError::Protocol)?;
        let Frame::HelloAck {
            accepted_capabilities,
            ..
        } = ack
        else {
            return Err(ClientError::Protocol);
        };
        *stage = HelloOutcome::Acked;
        self.kind.event(
            Level::Trace,
            "hello_ack_received",
            &[("op", Value::Count(self.operation))],
        );
        if let Some(frame) = padding.frame(accepted_capabilities)? {
            state
                .apply(Direction::Send, &frame)
                .map_err(|_| ClientError::Protocol)?;
            writer.send(&frame).await?;
        }
        Ok(())
    }
}

/// Exactly one OPEN after verified HTTP admission and HELLO_ACK.
/// No transport retry is permitted after this operation begins.
pub(crate) async fn finish_open(
    kind: CarrierKind,
    operation: u64,
    state: &mut Session,
    reader: &mut impl FrameReader,
    writer: &mut impl FrameWriter,
    open: &Frame,
    check: &(dyn Fn() -> Result<(), ClientError> + Sync),
) -> Result<(), ClientError> {
    check()?;
    state
        .apply(Direction::Send, open)
        .map_err(|_| ClientError::Protocol)?;
    // Credit waits can outlive the initial handoff check. Never resume
    // an OPEN frame after scope/retirement invalidation; a partial write
    // is terminal, not a reason to retry on a new carrier.
    if let Err(error) = writer.send_checked(open, check).await {
        writer.abort();
        return Err(error);
    }
    loop {
        let frame = reader.next().await?.ok_or(ClientError::Protocol)?;
        state
            .apply(Direction::Receive, &frame)
            .map_err(|_| ClientError::Protocol)?;
        match frame {
            Frame::Padding(_) => tokio::task::yield_now().await,
            Frame::OpenOk if state.tunnel_open() => return Ok(()),
            Frame::OpenError(code) => {
                kind.event(
                    Level::Warn,
                    "remote_open_refused",
                    &[
                        ("op", Value::Count(operation)),
                        ("code", Value::Count(code as u64)),
                    ],
                );
                return Err(ClientError::Open(code));
            }
            _ => return Err(ClientError::Protocol),
        }
    }
}

/// Select the current automatic mode without changing the mode cache.
/// Slot preparation is destination-free and may not establish retry evidence.
fn slot_mode(mode: Option<&AutoMode>, explicit: bool) -> Result<bool, ClientError> {
    match mode {
        Some(mode) => Ok(mode.select()?.stream_up),
        None => Ok(explicit),
    }
}

/// The adapter owns the transport handles. The shared lifecycle owns
/// pre-admission, exact digest lookup, OPEN commitment and replenishment.
pub(crate) trait PreparedAdapter: OpenAdapter {
    type Prepared: Send;

    fn route(&self) -> Option<crate::network_scope::Scope>;
    fn cache(&self) -> Option<&super::slots::Cache<Self::Prepared>>;
    fn usable(prepared: &Self::Prepared) -> bool;
    fn prepare<'a>(
        &'a self,
        operation: u64,
        stream_up: bool,
        stage: &'a mut HelloOutcome,
        warm_only: bool,
        digest: [u8; 32],
    ) -> impl Future<Output = Result<Self::Prepared, ClientError>> + Send + 'a;
    fn finish<'a>(
        &'a self,
        prepared: Self::Prepared,
        open: &'a Frame,
        operation: u64,
        stream_up: bool,
    ) -> impl Future<Output = Result<Self::Tunnel, ClientError>> + Send + 'a;
}

pub(crate) async fn prepare_slot<A: PreparedAdapter>(
    adapter: &A,
    digest: [u8; 32],
) -> Result<(crate::network_scope::Scope, bool, A::Prepared), ClientError> {
    let scope = adapter.route().ok_or(ClientError::Io)?;
    let stream_up = slot_mode(adapter.automatic_mode(), adapter.explicit_stream_up())?;
    let mut stage = HelloOutcome::Pending;
    let prepared = adapter
        .prepare(diagnostics::next_id(), stream_up, &mut stage, true, digest)
        .await?;
    if adapter.route() != Some(scope) || !A::usable(&prepared) {
        return Err(ClientError::Io);
    }
    Ok((scope, stream_up, prepared))
}

pub(crate) async fn open_prepared<A: PreparedAdapter>(
    adapter: &A,
    open: &Frame,
    digest: [u8; 32],
    operation: u64,
    stream_up: bool,
    stage: &mut HelloOutcome,
) -> Result<A::Tunnel, ClientError> {
    let ready = adapter
        .cache()
        .and_then(|cache| cache.take(adapter.route(), stream_up, digest, A::usable));
    let prepared = match ready {
        Some(slot) => {
            *stage = HelloOutcome::Acked;
            A::KIND.event(
                Level::Debug,
                "pre_admitted_slot_used",
                &[("op", Value::Count(operation))],
            );
            slot
        }
        None => {
            adapter
                .prepare(operation, stream_up, stage, false, digest)
                .await?
        }
    };
    if !A::usable(&prepared) {
        A::KIND.event(
            Level::Warn,
            "prepared_carrier_unusable",
            &[("op", Value::Count(operation))],
        );
        return Err(ClientError::Io);
    }
    // The adapter rechecks scope and commits the lease immediately before
    // the irreversible OPEN. Only successful OPEN can request another slot.
    let result = adapter.finish(prepared, open, operation, stream_up).await;
    if result.is_ok() {
        if let Some(cache) = adapter.cache() {
            cache.request(digest);
        }
    }
    result
}

/// Identical admission headers on both carriers. The digest is inserted
/// before padding and optional connection proof, and cannot be substituted
/// between upload and download.
pub(crate) struct AdmissionHeaders<'a> {
    pub routes: Option<&'a crate::split_http::IdentityRoutes>,
    pub uri: &'a http::Uri,
    pub authorization: &'a http::HeaderValue,
    pub pair_id: u32,
    pub digest: [u8; 32],
    pub padding: &'a crate::descriptor::Padding,
    pub binding: Option<&'a crate::channel_binding::Key>,
}

impl AdmissionHeaders<'_> {
    pub(crate) fn request(
        &self,
        leg: Option<crate::split_http::Leg>,
    ) -> Result<http::Request<()>, ClientError> {
        let request = match leg {
            Some(leg) => crate::split_http::request_for(
                self.routes,
                self.uri,
                leg,
                self.authorization,
                self.pair_id,
                self.digest,
            )?,
            None => crate::split_http::single_request(self.uri, self.authorization, self.digest)?,
        };
        crate::channel_binding::attach(self.binding, self.padding.request(request)?)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_udp(
    kind: CarrierKind,
    operation: u64,
    state: &Session,
    writer: &mut impl FrameWriter,
    reader: &mut impl FrameReader,
    mut first: Option<Vec<u8>>,
    mut upload: mpsc::Receiver<Vec<u8>>,
    download: mpsc::Sender<Vec<u8>>,
    flow: Option<&FlowLease>,
    record_data: impl Fn(usize) + Sync,
) -> Result<(), ClientError> {
    if !state.udp() {
        return Err(ClientError::Protocol);
    }
    let traffic = crate::traffic::enter_udp(crate::Role::Client, kind.h3(), false);
    kind.event(
        Level::Debug,
        "udp_relay_begin",
        &[("op", Value::Count(operation))],
    );
    let mut tx_state = state.clone();
    let mut rx_state = state.clone();
    let activity = crate::udp_relay::Activity::new();
    let writing = AtomicBool::new(false);
    let send_loop = async {
        let mut first_send = FirstSend::new(flow, PacketAction::Redirect);
        while let Some(data) = crate::udp_relay::next_datagram(&mut first, &mut upload).await {
            let size = data.len();
            let frame = Frame::Datagram(data);
            tx_state
                .apply(Direction::Send, &frame)
                .map_err(|_| ClientError::Protocol)?;
            first_send.attempt()?;
            writing.store(true, Ordering::Relaxed);
            writer
                .send_checked(&frame, &|| {
                    flow.map_or(Ok(()), |flow| flow.check_live(PacketAction::Redirect))
                })
                .await?;
            writing.store(false, Ordering::Relaxed);
            record_data(size);
            traffic.upload(size);
            activity.touch();
        }
        Ok::<(), ClientError>(())
    };
    let close = {
        let receive_loop = async {
            let mut delivery = FirstSend::new(flow, PacketAction::Redirect);
            loop {
                let frame = reader.next().await?.ok_or(ClientError::Protocol)?;
                rx_state
                    .apply(Direction::Receive, &frame)
                    .map_err(|_| ClientError::Protocol)?;
                match frame {
                    Frame::Datagram(data) => {
                        delivery.attempt()?;
                        let size = data.len();
                        // The carrier received these bytes even if local queue
                        // pressure drops the datagram. Rotation is not a delivery counter.
                        record_data(size);
                        if crate::udp_relay::deliver(&download, || data)? {
                            traffic.download(size);
                            activity.touch();
                        }
                    }
                    Frame::Padding(_) => tokio::task::yield_now().await,
                    Frame::Fin => return Ok::<(), ClientError>(()),
                    Frame::Abort(code) => return Err(ClientError::Open(code)),
                    _ => return Err(ClientError::Protocol),
                }
            }
        };
        // Retain the same reader future across local FIN. Dropping a pending
        // receive could lose partial carrier/decoder progress. Do not append
        // FIN to a cancelled, possibly partial frame write.
        tokio::pin!(receive_loop);
        let (result, peer_finished) = tokio::select! {
            result = send_loop => (result, false),
            result = &mut receive_loop => (result, true),
            () = activity.expire() => (Ok(()), false),
        };
        if writing.load(Ordering::Relaxed) || result.is_err() {
            let error = result.err().unwrap_or(ClientError::Timeout);
            writer.abort();
            kind.event(
                Level::Warn,
                "udp_relay_failed",
                &[
                    ("op", Value::Count(operation)),
                    ("reason", Value::Label(error_kind(&error))),
                ],
            );
            return Err(error);
        }
        async {
            if let Some(flow) = flow {
                flow.check_live(PacketAction::Redirect)?;
            }
            writer
                .finish_checked(&|| {
                    flow.map_or(Ok(()), |flow| flow.check_live(PacketAction::Redirect))
                })
                .await?;
            if !peer_finished {
                timeout(crate::relay_liveness::CLOSE_TIMEOUT, &mut receive_loop)
                    .await
                    .map_err(|_| ClientError::Timeout)??;
            }
            Ok(())
        }
        .await
    };
    // On peer-initiated close, send our FIN before waiting for HTTP EOF.
    // The server may be waiting for our request body to end.
    let close = match close {
        Ok(()) => {
            crate::relay_liveness::terminal_eof(
                reader.next(),
                ClientError::Timeout,
                ClientError::Protocol,
            )
            .await
        }
        Err(error) => Err(error),
    };
    match &close {
        Err(error) => {
            writer.abort();
            kind.event(
                Level::Warn,
                "udp_relay_failed",
                &[
                    ("op", Value::Count(operation)),
                    ("reason", Value::Label(error_kind(error))),
                ],
            );
        }
        Ok(()) => kind.event(
            Level::Debug,
            "udp_relay_completed",
            &[("op", Value::Count(operation))],
        ),
    }
    close
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_tcp<S: AsyncRead + AsyncWrite + Unpin>(
    kind: CarrierKind,
    operation: u64,
    state: &mut Session,
    writer: &mut impl FrameWriter,
    reader: &mut impl FrameReader,
    local: S,
    flow: Option<&FlowLease>,
    record_data: impl Fn(usize) + Sync,
) -> Result<(), ClientError> {
    if state.udp() {
        return Err(ClientError::Protocol);
    }
    let traffic = crate::traffic::enter(crate::Role::Client, kind.h3());
    kind.event(
        Level::Debug,
        "relay_begin",
        &[("op", Value::Count(operation))],
    );
    let (mut read, mut write) = tokio::io::split(local);
    let mut upload_state = state.clone();
    let mut download_state = state.clone();
    let activity = crate::relay_liveness::Activity::new();
    let (upload_done, upload_finished) = tokio::sync::oneshot::channel();
    let upload = async {
        let mut buffer = [0; crate::relay_batch::MAX_BATCH];
        let mut batch = crate::relay_batch::ReadyBatch::default();
        let mut first_send = FirstSend::new(flow, PacketAction::Redirect);
        loop {
            let size = batch
                .read(&mut read, &mut buffer)
                .await
                .map_err(|_| ClientError::Io)?;
            let frame = if size == 0 {
                Frame::Fin
            } else {
                Frame::Data(buffer[..size].to_vec())
            };
            kind.event(
                Level::Trace,
                "upload_frame",
                &[
                    ("op", Value::Count(operation)),
                    ("bytes", Value::Count(size as u64)),
                    ("fin", Value::Flag(size == 0)),
                ],
            );
            upload_state
                .apply(Direction::Send, &frame)
                .map_err(|_| ClientError::Protocol)?;
            if size == 0 {
                if let Some(flow) = flow {
                    flow.check_live(PacketAction::Redirect)?;
                }
                writer
                    .finish_checked(&|| {
                        flow.map_or(Ok(()), |flow| flow.check_live(PacketAction::Redirect))
                    })
                    .await?;
                activity.half_closed();
                let _ = upload_done.send(());
                return Ok::<(), ClientError>(());
            }
            first_send.attempt()?;
            writer
                .send_checked(&frame, &|| {
                    flow.map_or(Ok(()), |flow| flow.check_live(PacketAction::Redirect))
                })
                .await?;
            record_data(size);
            traffic.upload(size);
            activity.data(size);
        }
    };
    let download = async {
        let mut delivery = FirstSend::new(flow, PacketAction::Redirect);
        loop {
            let frame = reader.next().await?.ok_or(ClientError::Protocol)?;
            download_state
                .apply(Direction::Receive, &frame)
                .map_err(|_| ClientError::Protocol)?;
            match frame {
                Frame::Padding(_) => tokio::task::yield_now().await,
                Frame::Data(data) => {
                    kind.event(
                        Level::Trace,
                        "download_frame",
                        &[
                            ("op", Value::Count(operation)),
                            ("bytes", Value::Count(data.len() as u64)),
                        ],
                    );
                    timeout(
                        IO_TIMEOUT,
                        crate::relay_liveness::write_all_checked(
                            &mut write,
                            &data,
                            || delivery.attempt(),
                            |_| ClientError::Io,
                        ),
                    )
                    .await
                    .map_err(|_| ClientError::Timeout)??;
                    record_data(data.len());
                    traffic.download(data.len());
                    activity.data(data.len());
                }
                Frame::Fin => {
                    kind.event(
                        Level::Debug,
                        "download_fin",
                        &[("op", Value::Count(operation))],
                    );
                    timeout(
                        IO_TIMEOUT,
                        crate::relay_liveness::poll_io_checked(
                            |cx| std::pin::Pin::new(&mut write).poll_shutdown(cx),
                            || flow.map_or(Ok(()), |flow| flow.check_live(PacketAction::Redirect)),
                            |_| ClientError::Io,
                        ),
                    )
                    .await
                    .map_err(|_| ClientError::Timeout)??;
                    activity.half_closed();
                    break;
                }
                Frame::Abort(code) => return Err(ClientError::Open(code)),
                _ => return Err(ClientError::Protocol),
            }
        }
        if crate::relay_liveness::receive_tail(
            async {
                loop {
                    let frame = reader.next().await?;
                    if let Some(padding @ Frame::Padding(_)) = &frame {
                        if activity.both_finished() {
                            return Err(ClientError::Protocol);
                        }
                        download_state
                            .apply(Direction::Receive, padding)
                            .map_err(|_| ClientError::Protocol)?;
                        tokio::task::yield_now().await;
                        continue;
                    }
                    return Ok(frame);
                }
            },
            upload_finished,
            ClientError::Timeout,
        )
        .await?
        .is_some()
        {
            return Err(ClientError::Protocol);
        }
        Ok::<(), ClientError>(())
    };
    if let Err(error) = activity.run(upload, download, ClientError::Timeout).await {
        kind.event(
            Level::Warn,
            "relay_failed",
            &[
                ("op", Value::Count(operation)),
                ("reason", Value::Label(error_kind(&error))),
            ],
        );
        writer.abort();
        return Err(error);
    }
    kind.event(
        Level::Debug,
        "relay_completed",
        &[("op", Value::Count(operation))],
    );
    state
        .apply(Direction::Send, &Frame::Fin)
        .map_err(|_| ClientError::Protocol)?;
    state
        .apply(Direction::Receive, &Frame::Fin)
        .map_err(|_| ClientError::Protocol)?;
    state.finish().map_err(|_| ClientError::Protocol)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::VecDeque, sync::Mutex};

    struct HandshakeReader {
        frames: VecDeque<Frame>,
        silent: bool,
    }

    impl FrameReader for HandshakeReader {
        async fn next(&mut self) -> Result<Option<Frame>, ClientError> {
            match self.frames.pop_front() {
                Some(frame) => Ok(Some(frame)),
                None => std::future::pending().await,
            }
        }

        fn hello_silent(&self) -> bool {
            self.silent
        }
    }

    #[derive(Default)]
    struct HandshakeWriter(Vec<Frame>);

    impl FrameWriter for HandshakeWriter {
        async fn send<'a>(&'a mut self, frame: &'a Frame) -> Result<(), ClientError> {
            self.0.push(frame.clone());
            Ok(())
        }

        async fn finish(&mut self) -> Result<(), ClientError> {
            panic!("unexpected FIN during handshake")
        }
    }

    struct CloseReader(mpsc::Receiver<Frame>);

    impl FrameReader for CloseReader {
        async fn next(&mut self) -> Result<Option<Frame>, ClientError> {
            Ok(self.0.recv().await)
        }
    }

    struct CloseWriter {
        finished: Option<tokio::sync::oneshot::Sender<()>>,
        blocked: Option<tokio::sync::oneshot::Sender<()>>,
        aborted: bool,
    }

    impl FrameWriter for CloseWriter {
        async fn send<'a>(&'a mut self, _frame: &'a Frame) -> Result<(), ClientError> {
            self.blocked
                .take()
                .expect("unexpected payload")
                .send(())
                .unwrap();
            std::future::pending().await
        }

        async fn finish(&mut self) -> Result<(), ClientError> {
            self.finished
                .take()
                .expect("duplicate FIN")
                .send(())
                .unwrap();
            Ok(())
        }

        fn abort(&mut self) {
            self.aborted = true;
        }
    }

    fn udp_state() -> Session {
        let (mut state, _) = begin_hello().unwrap();
        state
            .apply(
                Direction::Receive,
                &Frame::HelloAck {
                    version: protocol::VERSION,
                    accepted_capabilities: 0,
                },
            )
            .unwrap();
        state
            .apply(
                Direction::Send,
                &Frame::OpenUdp {
                    address: crate::protocol::Address::V4([127, 0, 0, 1]),
                    port: 53,
                },
            )
            .unwrap();
        state.apply(Direction::Receive, &Frame::OpenOk).unwrap();
        state
    }

    #[tokio::test(start_paused = true)]
    async fn udp_rotation_counts_completed_upload_and_received_datagram_on_queue_overload() {
        struct MeterWriter(Option<tokio::sync::oneshot::Sender<()>>);
        impl FrameWriter for MeterWriter {
            async fn send<'a>(&'a mut self, frame: &'a Frame) -> Result<(), ClientError> {
                assert!(matches!(frame, Frame::Datagram(data) if data.as_slice() == [1, 2, 3]));
                Ok(())
            }
            async fn finish(&mut self) -> Result<(), ClientError> {
                self.0.take().unwrap().send(()).unwrap();
                Ok(())
            }
        }
        for kind in [CarrierKind::H2, CarrierKind::H3] {
            for full in [false, true] {
                let state = udp_state();
                let (upload, rx) = mpsc::channel(1);
                drop(upload);
                let (download, mut down) = mpsc::channel(1);
                if full {
                    download.try_send(vec![9]).unwrap();
                }
                let (peer, frames) = mpsc::channel(2);
                let mut reader = CloseReader(frames);
                let (finished, observed) = tokio::sync::oneshot::channel();
                let mut writer = MeterWriter(Some(finished));
                let bytes = std::sync::atomic::AtomicUsize::new(0);
                let (result, ()) = tokio::join!(
                    relay_udp(
                        kind,
                        1,
                        &state,
                        &mut writer,
                        &mut reader,
                        Some(vec![1, 2, 3]),
                        rx,
                        download,
                        None,
                        |size| {
                            bytes.fetch_add(size, Ordering::Relaxed);
                        }
                    ),
                    async move {
                        observed.await.unwrap();
                        peer.send(Frame::Datagram(vec![4, 5])).await.unwrap();
                        peer.send(Frame::Fin).await.unwrap();
                    },
                );
                assert_eq!(result, Ok(()));
                assert_eq!(bytes.load(Ordering::Relaxed), 5);
                assert_eq!(
                    down.try_recv().unwrap(),
                    if full { vec![9] } else { vec![4, 5] }
                );
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_peer_half_close_preserves_upload_and_requires_clean_tail() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        #[derive(Default)]
        struct Writer {
            frames: Vec<Frame>,
            finished: Option<tokio::sync::oneshot::Sender<()>>,
            aborted: bool,
        }

        impl FrameWriter for Writer {
            async fn send<'a>(&'a mut self, frame: &'a Frame) -> Result<(), ClientError> {
                self.frames.push(frame.clone());
                Ok(())
            }

            async fn finish(&mut self) -> Result<(), ClientError> {
                self.finished.take().unwrap().send(()).unwrap();
                Ok(())
            }

            fn abort(&mut self) {
                self.aborted = true;
            }
        }

        for kind in [CarrierKind::H2, CarrierKind::H3] {
            for trailing in [false, true] {
                let (mut state, _) = begin_hello().unwrap();
                state
                    .apply(
                        Direction::Receive,
                        &Frame::HelloAck {
                            version: protocol::VERSION,
                            accepted_capabilities: 0,
                        },
                    )
                    .unwrap();
                state
                    .apply(
                        Direction::Send,
                        &Frame::OpenTcp {
                            address: crate::protocol::Address::V4([127, 0, 0, 1]),
                            port: 80,
                        },
                    )
                    .unwrap();
                state.apply(Direction::Receive, &Frame::OpenOk).unwrap();

                let (local, mut app) = tokio::io::duplex(64);
                let (peer, frames) = mpsc::channel(2);
                let mut reader = CloseReader(frames);
                let (finished, observed) = tokio::sync::oneshot::channel();
                let mut writer = Writer {
                    finished: Some(finished),
                    ..Writer::default()
                };
                let exchange = async move {
                    peer.send(Frame::Data(vec![9, 8])).await.unwrap();
                    peer.send(Frame::Fin).await.unwrap();
                    let mut received = Vec::new();
                    app.read_to_end(&mut received).await.unwrap();
                    assert_eq!(received, [9, 8]);
                    app.write_all(&[1, 2, 3]).await.unwrap();
                    app.shutdown().await.unwrap();
                    observed.await.unwrap();
                    if trailing {
                        peer.send(Frame::Data(vec![4])).await.unwrap();
                    }
                };
                let (result, ()) = timeout(Duration::from_secs(5), async {
                    tokio::join!(
                        relay_tcp(
                            kind,
                            1,
                            &mut state,
                            &mut writer,
                            &mut reader,
                            local,
                            None,
                            |_| {}
                        ),
                        exchange,
                    )
                })
                .await
                .expect("half-close exchange stalled");
                assert_eq!(
                    result,
                    if trailing {
                        Err(ClientError::Protocol)
                    } else {
                        Ok(())
                    }
                );
                let mut sent = Vec::new();
                for frame in writer.frames {
                    match frame {
                        Frame::Data(bytes) => sent.extend(bytes),
                        _ => panic!("unexpected upload frame"),
                    }
                }
                assert_eq!(sent, [1, 2, 3]);
                assert!(writer.finished.is_none());
                assert_eq!(writer.aborted, trailing);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn udp_reciprocal_fin_waits_for_eof_and_rejects_trailing_frames() {
        for kind in [CarrierKind::H2, CarrierKind::H3] {
            for peer_first in [false, true] {
                for trailing in [false, true] {
                    let state = udp_state();
                    let (upload, rx) = mpsc::channel(1);
                    let _upload = if peer_first { Some(upload) } else { None };
                    let (download, _down) = mpsc::channel(1);
                    let (peer, frames) = mpsc::channel(2);
                    let mut reader = CloseReader(frames);
                    let (finished, observed) = tokio::sync::oneshot::channel();
                    let mut writer = CloseWriter {
                        finished: Some(finished),
                        blocked: None,
                        aborted: false,
                    };
                    let exchange = async move {
                        if peer_first {
                            peer.send(Frame::Fin).await.unwrap();
                        }
                        observed.await.unwrap();
                        if !peer_first {
                            peer.send(Frame::Fin).await.unwrap();
                        }
                        if trailing {
                            peer.send(Frame::Datagram(vec![1])).await.unwrap();
                        }
                        // Dropping the sender is the carrier's validated EOF.
                    };
                    let (result, ()) = tokio::join!(
                        relay_udp(
                            kind,
                            1,
                            &state,
                            &mut writer,
                            &mut reader,
                            None,
                            rx,
                            download,
                            None,
                            |_| {}
                        ),
                        exchange,
                    );
                    assert_eq!(
                        result,
                        if trailing {
                            Err(ClientError::Protocol)
                        } else {
                            Ok(())
                        }
                    );
                    assert_eq!(writer.aborted, trailing);
                    assert!(writer.finished.is_none());
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn both_fins_without_carrier_eof_abort_at_terminal_deadline() {
        use tokio::io::AsyncWriteExt;

        for kind in [CarrierKind::H2, CarrierKind::H3] {
            for udp in [false, true] {
                let (peer, frames) = mpsc::channel(1);
                peer.send(Frame::Fin).await.unwrap();
                // Keep the peer body open after FIN; no trailing data and
                // no EOF. The timeout must abort instead of declaring success.
                let mut reader = CloseReader(frames);
                let (finished, observed) = tokio::sync::oneshot::channel();
                let mut writer = CloseWriter {
                    finished: Some(finished),
                    blocked: None,
                    aborted: false,
                };
                let start = tokio::time::Instant::now();
                let result = if udp {
                    let state = udp_state();
                    let (upload, rx) = mpsc::channel(1);
                    drop(upload);
                    let (download, mut down) = mpsc::channel(1);
                    let result = relay_udp(
                        kind,
                        1,
                        &state,
                        &mut writer,
                        &mut reader,
                        None,
                        rx,
                        download,
                        None,
                        |_| panic!("unexpected payload"),
                    )
                    .await;
                    assert!(down.recv().await.is_none());
                    result
                } else {
                    let (mut state, _) = begin_hello().unwrap();
                    state
                        .apply(
                            Direction::Receive,
                            &Frame::HelloAck {
                                version: protocol::VERSION,
                                accepted_capabilities: 0,
                            },
                        )
                        .unwrap();
                    state
                        .apply(
                            Direction::Send,
                            &Frame::OpenTcp {
                                address: crate::protocol::Address::V4([127, 0, 0, 1]),
                                port: 80,
                            },
                        )
                        .unwrap();
                    state.apply(Direction::Receive, &Frame::OpenOk).unwrap();
                    let (local, mut app) = tokio::io::duplex(64);
                    app.shutdown().await.unwrap();
                    relay_tcp(
                        kind,
                        1,
                        &mut state,
                        &mut writer,
                        &mut reader,
                        local,
                        None,
                        |_| panic!("unexpected payload"),
                    )
                    .await
                };
                assert_eq!(result, Err(ClientError::Timeout));
                observed.await.unwrap();
                assert!(writer.aborted);
                assert!(writer.finished.is_none());
                let elapsed = start.elapsed();
                assert!(elapsed >= crate::relay_liveness::CLOSE_TIMEOUT);
                assert!(elapsed < crate::relay_liveness::CLOSE_TIMEOUT + Duration::from_secs(1));
                // Explicit drop proves the sender was alive for the entire
                // terminal wait rather than simulating a clean EOF.
                drop(peer);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn udp_peer_fin_cancels_partial_frame_without_appending_fin() {
        for kind in [CarrierKind::H2, CarrierKind::H3] {
            let state = udp_state();
            let (_upload, rx) = mpsc::channel(1);
            let (download, _down) = mpsc::channel(1);
            let (peer, frames) = mpsc::channel(1);
            let mut reader = CloseReader(frames);
            let (finished, _observed_fin) = tokio::sync::oneshot::channel();
            let (blocked, observed) = tokio::sync::oneshot::channel();
            let mut writer = CloseWriter {
                finished: Some(finished),
                blocked: Some(blocked),
                aborted: false,
            };
            let (result, ()) = tokio::join!(
                relay_udp(
                    kind,
                    1,
                    &state,
                    &mut writer,
                    &mut reader,
                    Some(vec![1]),
                    rx,
                    download,
                    None,
                    |_| panic!("partial handoff must not count as complete")
                ),
                async move {
                    observed.await.unwrap();
                    peer.send(Frame::Fin).await.unwrap();
                },
            );
            assert_eq!(result, Err(ClientError::Timeout));
            assert!(writer.aborted);
            assert!(writer.finished.is_some());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn shared_client_handshake_never_opens_before_ack_or_retries_denial() {
        let open = Frame::OpenTcp {
            address: crate::protocol::Address::V4([127, 0, 0, 1]),
            port: 80,
        };
        for kind in [CarrierKind::H2, CarrierKind::H3] {
            for silent in [false, true] {
                let (mut state, _) = begin_hello().unwrap();
                let mut reader = HandshakeReader {
                    frames: VecDeque::new(),
                    silent,
                };
                let mut writer = HandshakeWriter::default();
                let mut stage = HelloOutcome::Pending;
                assert_eq!(
                    Handshake {
                        kind,
                        operation: 1,
                        auto_stream_one: true
                    }
                    .acknowledge(
                        &mut state,
                        &mut reader,
                        &mut writer,
                        &crate::descriptor::Padding::default(),
                        &mut stage
                    )
                    .await,
                    Err(ClientError::Timeout)
                );
                assert_eq!(
                    stage,
                    if silent {
                        HelloOutcome::Silent
                    } else {
                        HelloOutcome::Pending
                    }
                );
                assert_eq!(
                    finish_open(
                        kind,
                        1,
                        &mut state,
                        &mut reader,
                        &mut writer,
                        &open,
                        &|| Ok(())
                    )
                    .await,
                    Err(ClientError::Protocol)
                );
                assert!(writer.0.is_empty());
            }

            let (mut state, _) = begin_hello().unwrap();
            let mut reader = HandshakeReader {
                frames: VecDeque::from([
                    Frame::HelloAck {
                        version: protocol::VERSION,
                        accepted_capabilities: 0,
                    },
                    Frame::OpenError(crate::protocol::ErrorCode::PolicyDenied),
                ]),
                silent: false,
            };
            let mut writer = HandshakeWriter::default();
            let mut stage = HelloOutcome::Pending;
            Handshake {
                kind,
                operation: 1,
                auto_stream_one: true,
            }
            .acknowledge(
                &mut state,
                &mut reader,
                &mut writer,
                &crate::descriptor::Padding::default(),
                &mut stage,
            )
            .await
            .unwrap();
            assert_eq!(stage, HelloOutcome::Acked);
            assert_eq!(
                finish_open(
                    kind,
                    1,
                    &mut state,
                    &mut reader,
                    &mut writer,
                    &open,
                    &|| Ok(())
                )
                .await,
                Err(ClientError::Open(crate::protocol::ErrorCode::PolicyDenied))
            );
            assert_eq!(writer.0, vec![open.clone()]);
            assert!(!state.tunnel_open());
        }
    }

    #[tokio::test]
    async fn admission_wait_checks_before_resuming_and_keeps_remote_error() {
        let live = AtomicBool::new(true);
        let polls = std::cell::Cell::new(0);
        let (entered, observed) = tokio::sync::oneshot::channel();
        let pending = async {
            polls.set(polls.get() + 1);
            entered.send(()).unwrap();
            std::future::pending::<Result<(), ()>>().await
        };
        let check = || {
            if live.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err(ClientError::Io)
            }
        };
        {
            let waiting = admission_wait(pending, &check, |_| ClientError::Http3);
            tokio::pin!(waiting);
            tokio::select! {
                _ = &mut waiting => panic!("admission unexpectedly completed"),
                result = observed => result.unwrap(),
            }
            live.store(false, Ordering::Release);
            assert_eq!(waiting.await, Err(ClientError::Io));
        }
        assert_eq!(polls.get(), 1);
        live.store(true, Ordering::Release);
        let result =
            admission_wait(async { Err::<(), _>(403) }, &check, ClientError::Rejected).await;
        assert_eq!(result, Err(ClientError::Rejected(403)));
    }

    #[tokio::test]
    async fn revoked_open_credit_wait_aborts_without_retry_or_ack_read() {
        for kind in [CarrierKind::H2, CarrierKind::H3] {
            let (mut state, _) = begin_hello().unwrap();
            state
                .apply(
                    Direction::Receive,
                    &Frame::HelloAck {
                        version: protocol::VERSION,
                        accepted_capabilities: 0,
                    },
                )
                .unwrap();
            let open = Frame::OpenTcp {
                address: crate::protocol::Address::V4([127, 0, 0, 1]),
                port: 80,
            };
            let (blocked, observed) = tokio::sync::oneshot::channel();
            let mut writer = CloseWriter {
                finished: None,
                blocked: Some(blocked),
                aborted: false,
            };
            let mut reader = HandshakeReader {
                frames: VecDeque::from([Frame::OpenOk]),
                silent: false,
            };
            let live = AtomicBool::new(true);
            let check = || {
                if live.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err(ClientError::Io)
                }
            };
            {
                let operation =
                    finish_open(kind, 1, &mut state, &mut reader, &mut writer, &open, &check);
                tokio::pin!(operation);
                tokio::select! {
                    _ = &mut operation => panic!("OPEN unexpectedly completed"),
                    result = observed => result.unwrap(),
                }
                live.store(false, Ordering::Release);
                assert_eq!(operation.await, Err(ClientError::Io));
            }
            assert!(writer.aborted);
            assert!(!state.tunnel_open());
            assert_eq!(reader.frames.len(), 1);
        }
    }

    struct Mock<const H3: bool>(Mutex<VecDeque<(HelloOutcome, Result<(), ClientError>)>>);
    impl<const H3: bool> OpenAdapter for Mock<H3> {
        type Tunnel = ();
        const KIND: CarrierKind = if H3 { CarrierKind::H3 } else { CarrierKind::H2 };
        fn explicit_stream_up(&self) -> bool {
            false
        }
        fn automatic_mode(&self) -> Option<&AutoMode> {
            None
        }
        async fn open_attempt<'a>(
            &'a self,
            _open: &'a Frame,
            _digest: [u8; 32],
            _operation: u64,
            _up: bool,
            stage: &'a mut HelloOutcome,
        ) -> Result<(), ClientError> {
            let (outcome, result) = self.0.lock().unwrap().pop_front().unwrap();
            *stage = outcome;
            result
        }
    }

    #[tokio::test]
    async fn common_http_driver_drop_cancels_owned_task() {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (lifetime_tx, lifetime_rx) = tokio::sync::oneshot::channel::<()>();
        let driver = Driver::spawn(async move {
            let _lifetime = lifetime_tx;
            entered_tx.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        entered_rx.await.unwrap();
        assert!(!driver.is_finished());
        drop(driver);
        assert!(tokio::time::timeout(Duration::from_secs(2), lifetime_rx)
            .await
            .unwrap()
            .is_err());
    }

    #[tokio::test]
    async fn cancelled_driver_batches_release_owned_loopback_sockets() {
        use tokio::{
            io::AsyncReadExt,
            net::{TcpListener, TcpStream},
            sync::oneshot,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        // Exercise real socket ownership with overlapping drivers. Peer EOF,
        // not an internal task counter, is the independent release oracle.
        timeout(Duration::from_secs(10), async {
            for _ in 0..16 {
                let mut drivers = Vec::new();
                let mut peers = Vec::new();
                let mut entered = Vec::new();
                for _ in 0..8 {
                    let (client, accepted) =
                        tokio::join!(TcpStream::connect(address), listener.accept());
                    let socket = client.unwrap();
                    let (peer, _) = accepted.unwrap();
                    let (tx, rx) = oneshot::channel();
                    drivers.push(Driver::spawn(async move {
                        tx.send(()).unwrap();
                        std::future::pending::<()>().await;
                        drop(socket);
                    }));
                    entered.push(rx);
                    peers.push(peer);
                }
                for ready in entered {
                    ready.await.unwrap();
                }
                drop(drivers);
                for mut peer in peers {
                    let mut byte = [0u8; 1];
                    assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
                }
            }
        })
        .await
        .expect("cancelled driver retained a loopback socket");
    }

    #[tokio::test]
    async fn common_handoff_rejects_retirement_scope_change_and_dead_driver() {
        use crate::connection_pool::Pool;
        for kind in [CarrierKind::H2, CarrierKind::H3] {
            for handoff in [Handoff::HttpAdmission, Handoff::Open] {
                for failure in 0..3 {
                    let pool = Pool::default();
                    let route = Some("127.0.0.1:0".parse().unwrap());
                    let mut live = pool
                        .acquire(route, true, |_| true, async { Ok(7u32) })
                        .await
                        .unwrap();
                    live.admitted();
                    let prepared = pool.try_existing(route, |_| true).unwrap();
                    assert!(
                        validate_handoff(kind, 1, &prepared, route, route, false, handoff).is_ok()
                    );
                    if failure == 0 {
                        live.retire();
                    }
                    let observed = if failure == 1 { None } else { route };
                    assert!(validate_handoff(
                        kind,
                        1,
                        &prepared,
                        route,
                        observed,
                        failure == 2,
                        handoff,
                    )
                    .is_err());
                    assert!(!live.accepting_new_streams());
                    drop(prepared);
                    assert_eq!(*live.connection(), 7);
                }
            }
        }
    }

    #[tokio::test]
    async fn shared_graceful_drain_only_retries_pre_hello_admission() {
        use crate::connection_pool::Pool;
        for kind in [CarrierKind::H2, CarrierKind::H3] {
            for graceful in [false, true] {
                let pool = Pool::default();
                let route = Some("127.0.0.1:0".parse().unwrap());
                let mut live = pool
                    .acquire(route, true, |_| true, async { Ok(7u32) })
                    .await
                    .unwrap();
                live.admitted();
                let first = pool.try_existing(route, |_| true).unwrap();
                let second = pool.try_existing(route, |_| true).unwrap();
                if graceful {
                    DrainEvidence::default().remote(&first);
                } else {
                    first.retire();
                    // A later refusal cannot relabel a locally retired entry.
                    DrainEvidence::default().remote(&first);
                }
                drop(first);
                assert!(!live.accepting_new_streams());
                let evidence = DrainEvidence::default();
                let result = evidence.before_hello(
                    &second,
                    validate_handoff(
                        kind,
                        1,
                        &second,
                        route,
                        route,
                        false,
                        Handoff::HttpAdmission,
                    ),
                );
                let mut stage = HelloOutcome::Pending;
                assert!(evidence.finish(result, &mut stage).is_err());
                assert_eq!(
                    stage,
                    if graceful {
                        HelloOutcome::Draining
                    } else {
                        HelloOutcome::Pending
                    }
                );

                // Neither a scope change nor an already acknowledged HELLO
                // can inherit a remote drain retry.
                let evidence = DrainEvidence::default();
                let result = evidence.before_hello(
                    &second,
                    validate_handoff(kind, 1, &second, route, None, false, Handoff::HttpAdmission),
                );
                let mut stage = HelloOutcome::Pending;
                assert_eq!(evidence.finish(result, &mut stage), Err(ClientError::Io));
                assert_eq!(stage, HelloOutcome::Pending);
                let mut stage = HelloOutcome::Acked;
                let evidence = DrainEvidence::default();
                evidence.remote(&second);
                assert_eq!(
                    evidence.finish::<()>(Err(ClientError::Http2), &mut stage),
                    Err(ClientError::Http2)
                );
                assert_eq!(stage, HelloOutcome::Acked);
                let mut stage = HelloOutcome::Pending;
                assert_eq!(
                    evidence.finish::<()>(Err(ClientError::Unauthorized), &mut stage),
                    Err(ClientError::Unauthorized)
                );
                assert_eq!(stage, HelloOutcome::Pending);
                drop(second);
                assert_eq!(*live.connection(), 7);
            }
        }
    }

    #[tokio::test]
    async fn admitted_h3_drain_retry_cannot_publish_new_unavailability() {
        let mock = Mock::<true>(Mutex::new(VecDeque::from([
            (HelloOutcome::Draining, Err(ClientError::Http3)),
            (HelloOutcome::Pending, Err(ClientError::QuicUnreachable)),
        ])));
        assert_eq!(
            open_selected(&mock, &Frame::Fin, [1; 32], 1).await,
            Err(ClientError::Timeout)
        );
        assert!(mock.0.lock().unwrap().is_empty());
    }
    #[tokio::test]
    async fn single_preopen_drain_retry_and_terminal_failure() {
        let mock = Mock::<false>(Mutex::new(VecDeque::from([
            (HelloOutcome::Draining, Err(ClientError::Http2)),
            (HelloOutcome::Draining, Err(ClientError::Http2)),
            (HelloOutcome::Acked, Ok(())),
        ])));
        assert_eq!(
            open_selected(&mock, &Frame::Fin, [1; 32], 1).await,
            Err(ClientError::Http2)
        );
        assert_eq!(mock.0.lock().unwrap().len(), 1);
        let denied = Mock::<true>(Mutex::new(VecDeque::from([
            (HelloOutcome::Pending, Err(ClientError::Tls)),
            (HelloOutcome::Acked, Ok(())),
        ])));
        assert_eq!(
            open_selected(&denied, &Frame::Fin, [1; 32], 1).await,
            Err(ClientError::Tls)
        );
        assert_eq!(denied.0.lock().unwrap().len(), 1);
    }
}
