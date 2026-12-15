//! One incremental frame queue for both directions of H2 and H3.
//! Transport adapters retain ownership of HTTP trailers and flow control.
use crate::protocol::{Decoder, Frame, ProtocolError};
use bytes::Buf;
use std::{
    collections::VecDeque,
    task::{Context, Poll},
    time::Duration,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum H3ReadError {
    Protocol,
    Transport,
    Timeout,
}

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

    /// H3 client and server expose the same body/trailer poll contract.
    /// Consume the borrowed body buffer inside the poll; no buffer or
    /// transport-specific error is held across an await.
    pub(crate) async fn next_h3<S, B: Buf>(
        &mut self,
        stream: &mut S,
        mut data: impl FnMut(
            &mut S,
            &mut Context<'_>,
        ) -> Poll<Result<Option<B>, h3::error::StreamError>>,
        mut trailers: impl FnMut(
            &mut S,
            &mut Context<'_>,
        )
            -> Poll<Result<Option<http::HeaderMap>, h3::error::StreamError>>,
        trailer_timeout: Duration,
    ) -> Result<Option<Frame>, H3ReadError> {
        loop {
            if let Some(frame) = self.pop() {
                return Ok(Some(frame));
            }
            let more = std::future::poll_fn(|cx| match data(stream, cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(_)) => Poll::Ready(Err(H3ReadError::Transport)),
                Poll::Ready(Ok(None)) => Poll::Ready(Ok(false)),
                Poll::Ready(Ok(Some(chunk))) => Poll::Ready(
                    self.feed_buf(chunk)
                        .map(|()| true)
                        .map_err(|_| H3ReadError::Protocol),
                ),
            })
            .await?;
            if !more {
                self.finish().map_err(|_| H3ReadError::Protocol)?;
                let received = tokio::time::timeout(
                    trailer_timeout,
                    std::future::poll_fn(|cx| trailers(stream, cx)),
                )
                .await
                .map_err(|_| H3ReadError::Timeout)?
                .map_err(|_| H3ReadError::Transport)?;
                if received.is_some() {
                    return Err(H3ReadError::Protocol);
                }
                return Ok(None);
            }
        }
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

    #[tokio::test(start_paused = true)]
    async fn h3_reader_keeps_order_and_rejects_trailers_and_truncated_eof() {
        async fn next(
            reader: &mut FrameQueue,
            chunks: &mut VecDeque<Bytes>,
            trailers: bool,
        ) -> Result<Option<Frame>, H3ReadError> {
            reader
                .next_h3(
                    chunks,
                    |chunks, _| Poll::Ready(Ok(chunks.pop_front())),
                    |_, _| Poll::Ready(Ok(trailers.then(http::HeaderMap::new))),
                    Duration::from_secs(2),
                )
                .await
        }

        let data = Frame::Data(vec![0x42; 8193]);
        let mut wire = protocol::encode(&data).unwrap();
        wire.extend(protocol::encode(&Frame::Fin).unwrap());
        for (complete, trailers) in [(true, false), (true, true), (false, false)] {
            let end = if complete { wire.len() } else { wire.len() - 1 };
            let mut chunks = VecDeque::from([
                Bytes::copy_from_slice(&wire[..3]),
                Bytes::copy_from_slice(&wire[3..end]),
            ]);
            let mut reader = FrameQueue::default();
            assert_eq!(
                next(&mut reader, &mut chunks, trailers).await.unwrap(),
                Some(data.clone())
            );
            if complete {
                assert_eq!(
                    next(&mut reader, &mut chunks, trailers).await.unwrap(),
                    Some(Frame::Fin)
                );
            }
            let result = next(&mut reader, &mut chunks, trailers).await;
            if complete && !trailers {
                assert_eq!(result.unwrap(), None);
            } else {
                assert!(matches!(result, Err(H3ReadError::Protocol)));
            }
            assert!(!reader.hello_silent());
        }
        let mut reader = FrameQueue::default();
        assert!(matches!(
            reader
                .next_h3(
                    &mut (),
                    |_, _| Poll::Ready(Ok(None::<Bytes>)),
                    |_, _| Poll::Pending,
                    Duration::from_secs(2),
                )
                .await,
            Err(H3ReadError::Timeout)
        ));
        assert!(!reader.hello_silent());
    }

    #[test]
    fn malformed_frame_corpus_is_rejected_at_every_chunk_boundary() {
        use ProtocolError::*;
        // Hand-written wire vectors, independent of the production encoder.
        // Each entry contains exactly one invalid frame or rejected header.
        let cases: &[(&[u8], ProtocolError)] = &[
            (&[0xff, 0, 0, 0, 0, 0], UnknownType),
            (&[0x11, 1, 0, 0, 0, 0], InvalidFlags),
            (&[0x10, 0, 0, 1, 0, 1], FrameTooLarge),
            (&[0x14, 0, 0, 0, 0xff, 0xe4], FrameTooLarge),
            (&[0x10, 0, 0xff, 0xff, 0xff, 0xff], FrameTooLarge),
            (&[0x11, 0, 0, 0, 0, 1, 0], InvalidLength),
            (&[0x04, 0, 0, 0, 0, 1, 0], InvalidLength),
            (&[0x01, 0, 0, 0, 0, 6, 0, 2, 0, 0, 0, 0], UnsupportedVersion),
            (
                &[0x02, 0, 0, 0, 0, 6, 0, 1, 0, 0, 0, 2],
                UnsupportedCapabilities,
            ),
            (&[0x12, 0, 0, 0, 0, 2, 0xff, 0xff], InvalidCode),
            (&[0x03, 0, 0, 0, 0, 5, 1, 0, 4, 0, 1], InvalidLength),
            (&[0x06, 0, 0, 0, 0, 6, 3, 0, 1, 0xff, 0, 1], InvalidAddress),
        ];
        for &(wire, expected) in cases {
            for h3 in [false, true] {
                for width in 1..=wire.len() {
                    let mut reader = FrameQueue::default();
                    let mut failure = None;
                    for chunk in wire.chunks(width) {
                        let result = if h3 {
                            reader.feed_buf(Bytes::copy_from_slice(chunk))
                        } else {
                            reader.feed(chunk)
                        };
                        assert!(reader.pop().is_none());
                        assert!(
                            reader.decoder.pending_len()
                                <= protocol::HEADER_LEN + protocol::MAX_PAYLOAD
                        );
                        if let Err(error) = result {
                            failure = Some(error);
                            break;
                        }
                    }
                    assert_eq!(
                        failure,
                        Some(expected),
                        "h3={h3} width={width} wire={wire:?}"
                    );
                    assert!(reader.finish().is_err());
                    assert!(!reader.hello_silent());
                }
            }
        }
    }

    #[test]
    fn truncated_data_never_becomes_a_delivered_frame() {
        let wire = [0x10, 0, 0, 0, 0, 3, 0x21, 0x22, 0x23];
        for end in 1..wire.len() {
            for h3 in [false, true] {
                let mut reader = FrameQueue::default();
                if h3 {
                    reader
                        .feed_buf(Bytes::copy_from_slice(&wire[..end]))
                        .unwrap();
                } else {
                    reader.feed(&wire[..end]).unwrap();
                }
                assert!(reader.pop().is_none());
                assert_eq!(reader.finish(), Err(ProtocolError::Truncated));
                assert!(!reader.hello_silent());
            }
        }
        // The same complete, independently specified frame must be accepted.
        for split in 0..=wire.len() {
            let mut reader = FrameQueue::default();
            reader.feed(&wire[..split]).unwrap();
            reader
                .feed_buf(Bytes::copy_from_slice(&wire[split..]))
                .unwrap();
            assert_eq!(reader.pop(), Some(Frame::Data(vec![0x21, 0x22, 0x23])));
            assert!(reader.pop().is_none());
            reader.finish().unwrap();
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
