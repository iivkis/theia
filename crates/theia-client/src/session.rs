//! Client-owned session resource and frame lifecycle. HTTP adapters supply
//! verified transport streams and scope observations; logging stays in the app.
use crate::connection_pool::Lease;
use std::{
    future::Future,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use theia_transport::{error::ClientError, transport_policy::HelloOutcome};
use theia_wire::protocol::{self, Direction, ErrorCode, Frame, Session};

pub const OPEN_TIMEOUT: Duration = Duration::from_secs(60);
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// The verified carrier owns its background HTTP driver. Dropping the
/// last carrier lease must cancel the task, never detach it.
pub struct Driver(tokio::task::JoinHandle<()>);

impl Driver {
    pub fn spawn(task: impl Future<Output = ()> + Send + 'static) -> Self {
        Self(tokio::spawn(task))
    }

    pub fn is_finished(&self) -> bool {
        self.0.is_finished()
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone, Copy)]
pub enum CarrierKind {
    H2,
    H3,
}
impl CarrierKind {
    pub fn h3(self) -> bool {
        matches!(self, Self::H3)
    }
}

/// HTTP admission may wait for stream credit; OPEN follows verified HELLO_ACK.
/// Both adapters must recheck the same carrier contract at each handoff.
#[derive(Clone, Copy)]
pub enum Handoff {
    HttpAdmission,
    Open,
}

pub fn validate_handoff<C, S: Eq>(
    kind: CarrierKind,
    lease: &Lease<C, S>,
    expected_scope: Option<S>,
    observed_scope: Option<S>,
    driver_finished: bool,
    handoff: Handoff,
    on_scope_changed: impl FnOnce(Handoff),
) -> Result<(), ClientError> {
    if expected_scope.is_some() && expected_scope != observed_scope {
        on_scope_changed(handoff);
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
pub struct DrainEvidence(AtomicBool);

impl DrainEvidence {
    pub fn remote<C, S>(&self, lease: &Lease<C, S>) {
        lease.retire_graceful();
        self.0.store(true, Ordering::Release);
    }

    pub fn before_hello<C, S>(
        &self,
        lease: &Lease<C, S>,
        result: Result<(), ClientError>,
    ) -> Result<(), ClientError> {
        if matches!(result, Err(ClientError::Http2 | ClientError::Http3))
            && lease.gracefully_retired()
        {
            self.0.store(true, Ordering::Release);
        }
        result
    }

    pub fn finish<T>(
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
pub async fn admission_wait<T, E>(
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

pub trait FrameWriter: Send {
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
        Box::pin(theia_relay::relay_liveness::checked_future(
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
        Box::pin(theia_relay::relay_liveness::checked_future(
            self.finish(),
            check,
        ))
    }
    /// Never append a FIN to an interrupted frame. H3 drops its request.
    fn abort(&mut self) {}
}
pub trait FrameReader: Send {
    fn next(&mut self) -> impl Future<Output = Result<Option<Frame>, ClientError>> + Send;

    /// Only a live, empty decoder can supply evidence of HELLO silence.
    fn hello_silent(&self) -> bool {
        false
    }
}

pub fn begin_hello() -> Result<(Session, Frame), ClientError> {
    let mut state = Session::new(protocol::Role::Client);
    let hello = Frame::Hello {
        version: protocol::VERSION,
        capabilities: protocol::CAP_PADDING,
    };
    state
        .apply(Direction::Send, &hello)
        .map_err(|_| ClientError::Protocol)?;
    Ok((state, hello))
}

/// Exactly one OPEN after verified HTTP admission and HELLO_ACK.
/// No transport retry is permitted after this operation begins.
pub async fn finish_open(
    state: &mut Session,
    reader: &mut impl FrameReader,
    writer: &mut impl FrameWriter,
    open: &Frame,
    check: &(dyn Fn() -> Result<(), ClientError> + Sync),
    on_refused: impl Fn(ErrorCode) + Send,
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
                on_refused(code);
                return Err(ClientError::Open(code));
            }
            _ => return Err(ClientError::Protocol),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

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

    struct Reader(VecDeque<Frame>);

    impl FrameReader for Reader {
        async fn next(&mut self) -> Result<Option<Frame>, ClientError> {
            Ok(self.0.pop_front())
        }
    }

    #[derive(Default)]
    struct Writer {
        frames: Vec<Frame>,
        aborted: bool,
    }

    impl FrameWriter for Writer {
        async fn send<'a>(&'a mut self, frame: &'a Frame) -> Result<(), ClientError> {
            self.frames.push(frame.clone());
            Ok(())
        }

        async fn finish(&mut self) -> Result<(), ClientError> {
            Ok(())
        }

        fn abort(&mut self) {
            self.aborted = true;
        }
    }

    #[tokio::test]
    async fn open_requires_ack_and_preserves_remote_denial() {
        let open = Frame::OpenTcp {
            address: protocol::Address::V4([127, 0, 0, 1]),
            port: 80,
        };
        let (mut state, _) = begin_hello().unwrap();
        let mut reader = Reader(VecDeque::from([Frame::OpenOk]));
        let mut writer = Writer::default();
        assert_eq!(
            finish_open(
                &mut state,
                &mut reader,
                &mut writer,
                &open,
                &|| Ok(()),
                |_| {},
            )
            .await,
            Err(ClientError::Protocol)
        );
        assert!(writer.frames.is_empty());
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
        let mut reader = Reader(VecDeque::from([Frame::OpenError(ErrorCode::PolicyDenied)]));
        let observed = AtomicBool::new(false);
        let result = finish_open(
            &mut state,
            &mut reader,
            &mut writer,
            &open,
            &|| Ok(()),
            |code| {
                assert_eq!(code, ErrorCode::PolicyDenied);
                observed.store(true, Ordering::Release);
            },
        )
        .await;
        assert_eq!(result, Err(ClientError::Open(ErrorCode::PolicyDenied)));
        assert!(observed.load(Ordering::Acquire));
        assert_eq!(writer.frames.len(), 1);
        assert!(!state.tunnel_open());
    }

    #[tokio::test]
    async fn retired_open_is_not_written_or_read() {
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
            address: protocol::Address::V4([127, 0, 0, 1]),
            port: 80,
        };
        let mut reader = Reader(VecDeque::from([Frame::OpenOk]));
        let mut writer = Writer::default();
        assert_eq!(
            finish_open(
                &mut state,
                &mut reader,
                &mut writer,
                &open,
                &|| Err(ClientError::Io),
                |_| panic!("unexpected refusal"),
            )
            .await,
            Err(ClientError::Io)
        );
        assert!(writer.frames.is_empty());
        assert_eq!(reader.0.len(), 1);
        assert!(!state.tunnel_open());
    }
}
