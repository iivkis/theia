//! Shared post-OPEN_OK data-plane liveness for H2/H3.
//! An idle direction is not a stalled tunnel. Only actual forwarded bytes
//! and successful half-closes refresh the per-tunnel progress deadline.
use std::{
    future::Future,
    sync::{
        atomic::{AtomicU8, Ordering},
        Mutex,
    },
    time::Duration,
};
use tokio::{
    sync::oneshot,
    time::{sleep_until, timeout, Instant},
};

pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Reauthorize carrier operations before every resumed poll and before
/// reporting success. The carrier owns cancellation of unfinished bytes.
pub(crate) async fn checked_future<T, E>(
    operation: impl Future<Output = Result<T, E>>,
    check: impl Fn() -> Result<(), E>,
) -> Result<T, E> {
    tokio::pin!(operation);
    std::future::poll_fn(|cx| {
        if let Err(error) = check() {
            return std::task::Poll::Ready(Err(error));
        }
        match operation.as_mut().poll(cx) {
            std::task::Poll::Ready(Ok(value)) => std::task::Poll::Ready(check().map(|()| value)),
            other => other,
        }
    })
    .await
}

/// Check authorization every time the I/O operation is polled, not just
/// before its first await. Shared by both XHTTP roles and direct relay.
pub(crate) async fn poll_io_checked<T, E>(
    mut operation: impl FnMut(&mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<T>>,
    mut check: impl FnMut() -> Result<(), E>,
    io_error: impl Fn(std::io::Error) -> E,
) -> Result<T, E> {
    std::future::poll_fn(|cx| {
        if let Err(error) = check() {
            return std::task::Poll::Ready(Err(error));
        }
        operation(cx).map(|result| result.map_err(&io_error))
    })
    .await
}

/// A complete payload may require several short writes. Every resumed
/// poll and every remaining slice is checked against the same authority.
pub(crate) async fn write_all_checked<E>(
    output: &mut (impl tokio::io::AsyncWrite + Unpin),
    mut bytes: &[u8],
    mut check: impl FnMut() -> Result<(), E>,
    io_error: impl Fn(std::io::Error) -> E,
) -> Result<(), E> {
    while !bytes.is_empty() {
        let n = poll_io_checked(
            |cx| std::pin::Pin::new(&mut *output).poll_write(cx, bytes),
            &mut check,
            &io_error,
        )
        .await?;
        if n == 0 {
            return Err(io_error(std::io::ErrorKind::WriteZero.into()));
        }
        bytes = &bytes[n..];
    }
    Ok(())
}

/// Validate a complete terminal HTTP body. Decoder and trailers validation
/// belong to the carrier reader; any additional protocol frame is invalid.
pub(crate) async fn terminal_eof<T, E>(
    next: impl Future<Output = Result<Option<T>, E>>,
    timeout_error: E,
    trailing_error: E,
) -> Result<(), E> {
    match timeout(CLOSE_TIMEOUT, next)
        .await
        .map_err(|_| timeout_error)??
    {
        None => Ok(()),
        Some(_) => Err(trailing_error),
    }
}

pub(crate) struct Activity {
    last: Mutex<Instant>,
    half_closes: AtomicU8,
}

impl Activity {
    pub(crate) fn new() -> Self {
        Self {
            last: Mutex::new(Instant::now()),
            half_closes: AtomicU8::new(0),
        }
    }

    pub(crate) fn data(&self, bytes: usize) {
        if bytes != 0 {
            self.fin();
        }
    }

    pub(crate) fn fin(&self) {
        // Never hold this small synchronous lock across an await.
        *self.last.lock().unwrap_or_else(|error| error.into_inner()) = Instant::now();
    }

    /// Called once per direction, after its FIN is successfully forwarded.
    pub(crate) fn half_closed(&self) {
        self.fin();
        self.half_closes.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn both_finished(&self) -> bool {
        self.half_closes.load(Ordering::Acquire) >= 2
    }

    fn deadline(&self) -> Instant {
        *self.last.lock().unwrap_or_else(|error| error.into_inner()) + IDLE_TIMEOUT
    }

    async fn idle(&self) {
        loop {
            sleep_until(self.deadline()).await;
            if Instant::now() >= self.deadline() {
                return;
            }
        }
    }

    pub(crate) async fn run<E>(
        &self,
        upload: impl Future<Output = Result<(), E>>,
        download: impl Future<Output = Result<(), E>>,
        idle_error: E,
    ) -> Result<(), E> {
        tokio::select! {
            biased;
            result = async { tokio::try_join!(upload, download).map(|_| ()) } => result,
            () = self.idle() => Err(idle_error),
        }
    }
}

/// While the opposite direction is active, FIN is only a half-close. Once
/// both FINs have been forwarded, require HTTP EOF promptly. Keep polling
/// the SAME decoder future if the opposite FIN arrives mid-frame/trailers.
pub(crate) async fn receive_tail<T, E>(
    tail: impl Future<Output = Result<T, E>>,
    mut opposite_finished: oneshot::Receiver<()>,
    timeout_error: E,
) -> Result<T, E> {
    tokio::pin!(tail);
    tokio::select! {
        result = &mut tail => result,
        _ = &mut opposite_finished => {
            timeout(CLOSE_TIMEOUT, &mut tail).await.map_err(|_| timeout_error)?
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn carrier_credit_resume_cannot_poll_after_revocation() {
        use std::{
            cell::Cell,
            task::{Context, Poll, Waker},
        };
        let allowed = Cell::new(true);
        let polls = Cell::new(0);
        let operation = std::future::poll_fn(|_| {
            polls.set(polls.get() + 1);
            Poll::Pending::<Result<(), &str>>
        });
        let mut guarded = Box::pin(checked_future(operation, || {
            if allowed.get() {
                Ok(())
            } else {
                Err("revoked")
            }
        }));
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(guarded.as_mut().poll(&mut cx), Poll::Pending);
        allowed.set(false);
        assert_eq!(guarded.as_mut().poll(&mut cx), Poll::Ready(Err("revoked")));
        assert_eq!(polls.get(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn terminal_eof_rejects_trailing_frames_and_missing_http_end() {
        assert_eq!(
            terminal_eof(async { Ok::<Option<u8>, _>(None) }, "timeout", "trailing").await,
            Ok(())
        );
        assert_eq!(
            terminal_eof(async { Ok(Some(1u8)) }, "timeout", "trailing").await,
            Err("trailing")
        );
        assert_eq!(
            terminal_eof(
                async { Err::<Option<u8>, _>("decoder") },
                "timeout",
                "trailing"
            )
            .await,
            Err("decoder")
        );
        assert_eq!(
            terminal_eof(
                std::future::pending::<Result<Option<u8>, &str>>(),
                "timeout",
                "trailing"
            )
            .await,
            Err("timeout")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn forwarded_bytes_extend_shared_idle_but_empty_frames_do_not() {
        let activity = Activity::new();
        tokio::time::advance(Duration::from_secs(20)).await;
        activity.data(1);
        tokio::time::advance(Duration::from_secs(20)).await;
        activity.data(0);
        assert!(timeout(Duration::from_secs(9), activity.idle())
            .await
            .is_err());
        assert!(timeout(Duration::from_secs(2), activity.idle())
            .await
            .is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn fin_extends_idle_and_tail_waits_for_opposite_fin() {
        let activity = Activity::new();
        tokio::time::advance(Duration::from_secs(20)).await;
        activity.fin();
        assert!(timeout(Duration::from_secs(20), activity.idle())
            .await
            .is_err());

        let (done, finished) = oneshot::channel();
        let tail = async {
            tokio::time::sleep(Duration::from_secs(20)).await;
            Ok::<(), &'static str>(())
        };
        let (result, ()) = tokio::join!(receive_tail(tail, finished, "close timeout"), async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            done.send(()).unwrap();
        });
        assert_eq!(result, Err("close timeout"));
    }

    #[tokio::test(start_paused = true)]
    async fn terminal_tail_keeps_inflight_read_across_opposite_fin() {
        use tokio::io::AsyncReadExt;

        let (mut decoder, mut peer) = tokio::io::duplex(8);
        let (done, finished) = oneshot::channel();
        let (entered, observed) = oneshot::channel();
        let tail = async {
            let first = decoder.read_u8().await.map_err(|_| "read")?;
            entered.send(()).unwrap();
            let second = decoder.read_u8().await.map_err(|_| "read")?;
            Ok::<_, &str>([first, second])
        };
        let exchange = async move {
            use tokio::io::AsyncWriteExt;
            peer.write_all(&[1]).await.unwrap();
            observed.await.unwrap();
            done.send(()).unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            peer.write_all(&[2]).await.unwrap();
        };
        let (result, ()) = tokio::join!(receive_tail(tail, finished, "timeout"), exchange);
        assert_eq!(result, Ok([1, 2]));
    }

    #[tokio::test(start_paused = true)]
    async fn idle_and_peer_error_drop_the_other_pending_direction() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct DropNotice<'a>(&'a AtomicBool);
        impl Drop for DropNotice<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        for peer_error in [false, true] {
            for upload_pending in [false, true] {
                let activity = Activity::new();
                let dropped = AtomicBool::new(false);
                let notice = DropNotice(&dropped);
                let pending = async move {
                    let _notice = notice;
                    std::future::pending::<Result<(), &str>>().await
                };
                let other = async {
                    if peer_error {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        Err("peer")
                    } else {
                        std::future::pending::<Result<(), &str>>().await
                    }
                };
                let result = if upload_pending {
                    activity.run(pending, other, "idle").await
                } else {
                    activity.run(other, pending, "idle").await
                };
                assert_eq!(result, Err(if peer_error { "peer" } else { "idle" }));
                assert!(dropped.load(Ordering::SeqCst));
            }
        }
    }

    // Exercise the real shared deadline implementation with paused Tokio time.
    // No network-soak claim: the real H2/H3 socket matrix is separately bounded.
    #[tokio::test(start_paused = true)]
    async fn sustained_progress_beyond_300_seconds_in_either_direction() {
        for upload_active in [true, false] {
            let activity = Activity::new();
            let started = Instant::now();
            let progress = async {
                for _ in 0..32 {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    activity.data(4096);
                }
                Err("peer finished")
            };
            let inactive = std::future::pending::<Result<(), &'static str>>();
            let result = if upload_active {
                activity.run(progress, inactive, "idle").await
            } else {
                activity.run(inactive, progress, "idle").await
            };
            assert_eq!(result, Err("peer finished"));
            assert!(started.elapsed() >= Duration::from_secs(320));
            assert!(timeout(Duration::from_secs(29), activity.idle())
                .await
                .is_err());
            assert!(timeout(Duration::from_secs(2), activity.idle())
                .await
                .is_ok());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_direction_does_not_override_other_direction_progress() {
        let activity = Activity::new();
        let result = activity
            .run(
                std::future::pending::<Result<(), &'static str>>(),
                async {
                    for _ in 0..5 {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        activity.data(1);
                    }
                    Err("peer error")
                },
                "idle",
            )
            .await;
        assert_eq!(result, Err("peer error"));
    }
}

#[cfg(test)]
mod padding_tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn padding_does_not_refresh_idle() {
        let activity = Activity::new();
        let result = activity
            .run(
                async {
                    loop {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        // Receiving a padding frame deliberately does not call data/fin.
                        tokio::task::yield_now().await;
                    }
                },
                std::future::pending::<Result<(), &'static str>>(),
                "idle",
            )
            .await;
        assert_eq!(result, Err("idle"));
        activity.half_closed();
        assert!(!activity.both_finished());
        activity.half_closed();
        assert!(activity.both_finished());
    }
}
