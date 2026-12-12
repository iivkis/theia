//! Shared H2 frame emission. An interrupted frame is never resumed by
//! another operation or followed by a protocol FIN/ABORT.
use crate::protocol::{self, Frame};
use bytes::Bytes;
use std::task::{Context, Poll};

struct PendingFrame<'a> {
    stream: &'a mut h2::SendStream<Bytes>,
    incomplete: bool,
}

impl Drop for PendingFrame<'_> {
    fn drop(&mut self) {
        if self.incomplete {
            self.stream.send_reset(h2::Reason::CANCEL);
        }
    }
}

// Waiting for H2 credit is itself a suspendable operation. Recheck on
// every resumed poll, not merely when credit finally becomes available.
async fn wait_capacity<E: Copy>(
    mut poll: impl FnMut(&mut Context<'_>) -> Poll<Option<Result<usize, h2::Error>>>,
    check: &impl Fn() -> Result<(), E>,
    transport_error: E,
) -> Result<usize, E> {
    std::future::poll_fn(|cx| {
        if let Err(error) = check() {
            return Poll::Ready(Err(error));
        }
        poll(cx).map(|result| result.ok_or(transport_error)?.map_err(|_| transport_error))
    })
    .await
}

pub(crate) async fn send<E>(
    stream: &mut h2::SendStream<Bytes>,
    frame: &Frame,
    end: bool,
    check: impl Fn() -> Result<(), E>,
    protocol_error: E,
    transport_error: E,
) -> Result<(), E>
where
    E: Copy,
{
    let mut bytes = Bytes::from(protocol::encode(frame).map_err(|_| protocol_error)?);
    let mut pending = PendingFrame {
        stream,
        incomplete: true,
    };
    while !bytes.is_empty() {
        check()?;
        pending.stream.reserve_capacity(bytes.len());
        let capacity = if pending.stream.capacity() == 0 {
            wait_capacity(
                |cx| pending.stream.poll_capacity(cx),
                &check,
                transport_error,
            )
            .await?
        } else {
            pending.stream.capacity()
        };
        // Credit may arrive after revocation. Check again before submitting
        // each fragment, including the final END_STREAM fragment.
        check()?;
        if capacity == 0 {
            continue;
        }
        let part = bytes.split_to(capacity.min(bytes.len()));
        pending
            .stream
            .send_data(part, end && bytes.is_empty())
            .map_err(|_| transport_error)?;
    }
    check()?;
    pending.incomplete = false;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, future::Future, task::Waker};

    #[test]
    fn revoked_credit_wait_never_polls_transport_again() {
        let live = Cell::new(true);
        let polls = Cell::new(0);
        let check = || if live.get() { Ok(()) } else { Err("revoked") };
        let mut waiting = std::pin::pin!(wait_capacity(
            |_| {
                polls.set(polls.get() + 1);
                Poll::Pending
            },
            &check,
            "transport",
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        live.set(false);
        assert_eq!(waiting.as_mut().poll(&mut cx), Poll::Ready(Err("revoked")));
        assert_eq!(polls.get(), 1);
    }
}
