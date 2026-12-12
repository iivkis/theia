//! Common H3 frame encoding and bounded transport write for both roles.
//! Callers retain the independent send/receive halves and their error policy.
use crate::protocol::{self, Frame};
use bytes::Bytes;
use std::{future::Future, time::Duration};

pub(crate) async fn send<E, T, F>(
    frame: &Frame,
    timeout: Duration,
    write: impl FnOnce(Bytes) -> F,
    protocol_error: E,
    timeout_error: E,
    transport_error: E,
) -> Result<(), E>
where
    F: Future<Output = Result<(), T>>,
{
    let bytes = Bytes::from(protocol::encode(frame).map_err(|_| protocol_error)?);
    tokio::time::timeout(timeout, write(bytes))
        .await
        .map_err(|_| timeout_error)?
        .map_err(|_| transport_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shared_writer_preserves_frame_and_role_specific_errors() {
        for errors in [[1, 2, 3], [4, 5, 6]] {
            let [protocol_error, timeout_error, transport_error] = errors;
            let frame = Frame::Fin;
            let expected = protocol::encode(&frame).unwrap();
            assert_eq!(
                send(
                    &frame,
                    Duration::from_secs(1),
                    |bytes| async move {
                        assert_eq!(bytes.as_ref(), expected.as_slice());
                        Ok::<(), ()>(())
                    },
                    protocol_error,
                    timeout_error,
                    transport_error,
                )
                .await,
                Ok(())
            );
            assert_eq!(
                send(
                    &frame,
                    Duration::from_secs(1),
                    |_| async { Err::<(), ()>(()) },
                    protocol_error,
                    timeout_error,
                    transport_error,
                )
                .await,
                Err(transport_error)
            );
            assert_eq!(
                send(
                    &frame,
                    Duration::ZERO,
                    |_| std::future::pending::<Result<(), ()>>(),
                    protocol_error,
                    timeout_error,
                    transport_error,
                )
                .await,
                Err(timeout_error)
            );
        }
    }
}
