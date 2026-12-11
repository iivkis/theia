//! Shared H2 frame emission. An interrupted frame is never resumed by
//! another operation or followed by a protocol FIN/ABORT.
use crate::protocol::{self, Frame};
use bytes::Bytes;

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
            std::future::poll_fn(|cx| pending.stream.poll_capacity(cx))
                .await
                .ok_or(transport_error)?
                .map_err(|_| transport_error)?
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
