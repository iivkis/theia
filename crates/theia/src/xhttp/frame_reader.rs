//! One incremental frame queue for both directions of H2 and H3.
//! Transport adapters retain ownership of HTTP trailers and flow control.
use crate::protocol::{Decoder, Frame, ProtocolError};
use bytes::Buf;
use std::collections::VecDeque;

#[derive(Default)]
pub(crate) struct FrameQueue {
    decoder: Decoder,
    ready: VecDeque<Frame>,
    #[cfg(any(feature = "client-runtime", test))]
    eof: bool,
}

impl FrameQueue {
    pub(crate) fn pop(&mut self) -> Option<Frame> {
        self.ready.pop_front()
    }

    pub(crate) fn feed(&mut self, chunk: &[u8]) -> Result<(), ProtocolError> {
        self.ready.extend(self.decoder.feed(chunk)?);
        Ok(())
    }

    pub(crate) fn feed_buf(&mut self, mut data: impl Buf) -> Result<(), ProtocolError> {
        // Keep individual decoder feeds bounded even for coalesced H3 data.
        while data.has_remaining() {
            let n = data.remaining().min(4096);
            self.feed(&data.copy_to_bytes(n))?;
        }
        Ok(())
    }

    pub(crate) fn finish(&mut self) -> Result<(), ProtocolError> {
        #[cfg(any(feature = "client-runtime", test))]
        {
            self.eof = true;
        }
        self.decoder.finish()
    }

    #[cfg(any(feature = "client-runtime", test))]
    pub(crate) fn hello_silent(&self) -> bool {
        !self.eof && self.decoder.pending_len() == 0
    }

    pub(crate) async fn next_h2<E: Copy>(
        &mut self,
        incoming: &mut h2::RecvStream,
        protocol_error: E,
        transport_error: E,
    ) -> Result<Option<Frame>, E> {
        loop {
            if let Some(frame) = self.pop() {
                return Ok(Some(frame));
            }
            let Some(chunk) = incoming.data().await else {
                self.finish().map_err(|_| protocol_error)?;
                if incoming
                    .trailers()
                    .await
                    .map_err(|_| transport_error)?
                    .is_some()
                {
                    return Err(protocol_error);
                }
                return Ok(None);
            };
            let chunk = chunk.map_err(|_| transport_error)?;
            self.feed(&chunk).map_err(|_| protocol_error)?;
            incoming
                .flow_control()
                .release_capacity(chunk.len())
                .map_err(|_| transport_error)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol;
    use bytes::Bytes;

    #[test]
    fn fragmented_and_coalesced_frames_keep_wire_order() {
        let expected = [Frame::Data(vec![0x42; 8193]), Frame::Fin];
        let mut wire = protocol::encode(&expected[0]).unwrap();
        wire.extend(protocol::encode(&expected[1]).unwrap());
        for h3 in [false, true] {
            let mut reader = FrameQueue::default();
            assert!(reader.hello_silent());
            reader.feed(&wire[..3]).unwrap();
            assert!(!reader.hello_silent());
            assert!(reader.pop().is_none());
            if h3 {
                reader.feed_buf(Bytes::copy_from_slice(&wire[3..])).unwrap();
            } else {
                reader.feed(&wire[3..]).unwrap();
            }
            for frame in &expected {
                assert_eq!(reader.pop().as_ref(), Some(frame));
            }
            assert!(reader.pop().is_none());
            reader.finish().unwrap();
            assert!(!reader.hello_silent());
        }
    }

    #[test]
    fn truncated_eof_is_not_a_silent_hello_timeout() {
        let wire = protocol::encode(&Frame::Fin).unwrap();
        let mut reader = FrameQueue::default();
        reader.feed(&wire[..wire.len() - 1]).unwrap();
        assert!(reader.finish().is_err());
        assert!(!reader.hello_silent());
        assert!(reader.pop().is_none());
    }
}
