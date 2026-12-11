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

/// Validate a complete terminal HTTP body. Decoder and trailers validation
/// belong to the carrier reader; any additional protocol frame is invalid.
pub(crate) async fn terminal_eof<T, E>(
    next: impl Future<Output = Result<Option<T>, E>>,
    timeout_error: E,
    trailing_error: E,
) -> Result<(), E> {
    match timeout(CLOSE_TIMEOUT, next).await.map_err(|_| timeout_error)?? {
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
