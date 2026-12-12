//! Guard a socket at every I/O poll. The owner still supplies the deadline,
//! cancellation wakeup, scope and policy. Dropping the future drops its socket.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Preserve every byte consumed by first-flight inspection, including
/// incomplete records, data beyond the first handshake and malformed TLS.
/// Normal TLS or the relay sees the original byte stream exactly once.
pub struct Prefixed<T> {
    inner: T,
    prefix: bytes::Bytes,
}

impl<T> Prefixed<T> {
    pub(crate) fn new(inner: T, prefix: bytes::Bytes) -> Self {
        Self { inner, prefix }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Prefixed<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let count = out.remaining().min(self.prefix.len());
            out.put_slice(&self.prefix.split_to(count));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, out)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Prefixed<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, input)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) struct GuardedIo<'a, T> {
    inner: T,
    live: &'a (dyn Fn() -> bool + Sync),
    written: Option<&'a std::sync::atomic::AtomicU64>,
    #[cfg(any(feature = "client-runtime", test))]
    first_send: Option<crate::routing::flow::FirstSend<'a>>,
}

impl<'a, T> GuardedIo<'a, T> {
    pub(crate) fn new(inner: T, live: &'a (dyn Fn() -> bool + Sync)) -> Self {
        Self {
            inner,
            live,
            written: None,
            #[cfg(any(feature = "client-runtime", test))]
            first_send: None,
        }
    }

    #[cfg(windows)]
    pub(crate) fn counted(mut self, counter: &'a std::sync::atomic::AtomicU64) -> Self {
        self.written = Some(counter);
        self
    }

    #[cfg(all(windows, any(feature = "client-runtime", test)))]
    pub(crate) fn with_flow(
        mut self,
        flow: &'a crate::routing::flow::FlowLease,
        action: crate::routing::PacketAction,
    ) -> Self {
        self.first_send = Some(crate::routing::flow::FirstSend::new(Some(flow), action));
        self
    }

    fn check(&self) -> io::Result<()> {
        if (self.live)() {
            Ok(())
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for GuardedIo<'_, T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.check() {
            return Poll::Ready(Err(error));
        }
        let filled = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Err(error) = this.check() {
            // The transport may have completed while authority was lost.
            // Do not publish those bytes in the caller's ReadBuf, even if a
            // caller inspects it after the error. Preserve any prior prefix.
            buf.set_filled(filled);
            return Poll::Ready(Err(error));
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for GuardedIo<'_, T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Err(error) = this.check() {
            return Poll::Ready(Err(error));
        }
        // Reserve the action before the first attempted payload in either
        // direction, including server-first protocols. No retry/fallback
        // can change the action after a partial or uncertain write.
        #[cfg(any(feature = "client-runtime", test))]
        if !buf.is_empty() {
            if let Some(first_send) = &mut this.first_send {
                if first_send.attempt().is_err() {
                    return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
                }
            }
        }
        // First-send commitment is not a new grant. Recheck after its
        // policy/OS observation before the transport is polled. Do not
        // duplicate the external check on transports without a flow.
        #[cfg(any(feature = "client-runtime", test))]
        if this.first_send.is_some() && !buf.is_empty() {
            if let Err(error) = this.check() {
                return Poll::Ready(Err(error));
            }
        }
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result {
            if let Some(counter) = this.written {
                counter.fetch_add(*n as u64, std::sync::atomic::Ordering::Relaxed);
            }
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.check() {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.check() {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// A blocked socket may not wake itself when permission changes.
pub(crate) async fn revoked(live: &(dyn Fn() -> bool + Sync)) {
    while live() {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn prefixed_transport_replays_exact_bytes_once_and_delegates_writes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut peer, stream) = tokio::io::duplex(128);
        peer.write_all(b"tail").await.unwrap();
        let mut replay = Prefixed::new(stream, bytes::Bytes::from_static(b"head"));
        let mut observed = [0; 8];
        replay.read_exact(&mut observed).await.unwrap();
        assert_eq!(&observed, b"headtail");
        replay.write_all(b"reply").await.unwrap();
        let mut response = [0; 5];
        peer.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"reply");
    }
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn revocation_during_read_does_not_publish_new_bytes() {
        use std::task::Waker;

        struct RevokingReader<'a>(&'a AtomicBool);
        impl AsyncRead for RevokingReader<'_> {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                buf.put_slice(b"late");
                self.0.store(false, Ordering::Release);
                Poll::Ready(Ok(()))
            }
        }

        let allowed = AtomicBool::new(true);
        let live = || allowed.load(Ordering::Acquire);
        let mut guarded = GuardedIo::new(RevokingReader(&allowed), &live);
        let mut storage = [0; 8];
        let mut buf = ReadBuf::new(&mut storage);
        buf.put_slice(b"old");
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Err(error)) = Pin::new(&mut guarded).poll_read(&mut cx, &mut buf)
        else {
            panic!("revoked read must fail");
        };
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(buf.filled(), b"old");
    }

    #[test]
    fn revocation_between_admission_and_write_poll_never_calls_transport() {
        use std::task::Waker;

        struct ForbiddenWriter;
        impl AsyncWrite for ForbiddenWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &[u8],
            ) -> Poll<io::Result<usize>> {
                panic!("revoked writer was polled")
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                panic!("unexpected flush")
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                panic!("unexpected shutdown")
            }
        }

        let calls = std::sync::atomic::AtomicUsize::new(0);
        let live = || calls.fetch_add(1, Ordering::AcqRel) == 0;
        let mut guarded = GuardedIo::new(ForbiddenWriter, &live);
        guarded.first_send = Some(crate::routing::flow::FirstSend::new(
            None,
            crate::routing::PacketAction::Pass,
        ));
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(Err(error)) = Pin::new(&mut guarded).poll_write(&mut cx, b"late")
        else {
            panic!("revoked write must fail");
        };
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn revoked_socket_refuses_next_write_and_read() {
        let (socket, mut peer) = tokio::io::duplex(16);
        let allowed = AtomicBool::new(true);
        let live = || allowed.load(Ordering::Acquire);
        let mut guarded = GuardedIo::new(socket, &live);
        guarded.write_all(b"first").await.unwrap();
        allowed.store(false, Ordering::Release);
        assert!(guarded.write_all(b"second").await.is_err());
        assert!(guarded.read_u8().await.is_err());
        let mut data = [0; 5];
        peer.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"first");
        drop(guarded);
        assert_eq!(peer.read(&mut data).await.unwrap(), 0);
    }
}
