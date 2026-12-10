//! Shared server-side SmartTheia protocol lifecycle. HTTP framing, credit and
//! reset signaling belong to the carrier adapters, not the routing policy.
use crate::{
    diagnostics::{self, Level, Value},
    protocol::{self, Direction, ErrorCode, Frame, Role, Session},
    server::{GenerationPhase, ServerContext, ServerError, SessionPermit},
};
use std::{future::Future, time::Duration};
use tokio::{io::AsyncWriteExt, net::TcpStream, sync::watch, time::timeout};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const FRAME_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) trait Reader: Send {
    fn next(&mut self) -> impl Future<Output = Result<Option<Frame>, ServerError>> + Send;
}

pub(crate) trait Writer: Send {
    const H3: bool;
    fn send<'a>(
        &'a mut self,
        frame: &'a Frame,
    ) -> impl Future<Output = Result<(), ServerError>> + Send + 'a;
    /// H2 exposes a separate response reset notification; H3 reports
    /// cancellation through its request stream I/O.
    fn reset(&mut self) -> impl Future<Output = ServerError> + Send;
}

fn event<W: Writer>(level: Level, name: &'static str, fields: &[(&'static str, Value)]) {
    diagnostics::emit(
        level,
        if W::H3 { "server.h3" } else { "server.h2" },
        name,
        fields,
        file!(),
        line!(),
    );
}

macro_rules! event {
    ($writer:ty, $level:ident, $name:literal $(, $key:literal = $value:expr)* $(,)?) => {
        event::<$writer>(Level::$level, $name, &[$(($key, $value)),*])
    };
}

pub(crate) async fn handle_frames<R: Reader, W: Writer>(
    incoming: &mut R,
    outgoing: &mut W,
    context: &ServerContext,
    session_id: u64,
    permit: &SessionPermit,
    phase: &watch::Receiver<GenerationPhase>,
) -> Result<(), ServerError> {
    let mut state = Session::new(Role::Server);
    let opened = timeout(HANDSHAKE_TIMEOUT, async {
        let hello = incoming.next().await?.ok_or(ServerError::Protocol)?;
        state
            .apply(Direction::Receive, &hello)
            .map_err(|_| ServerError::Protocol)?;
        let Frame::Hello { capabilities, .. } = hello else {
            return Err(ServerError::Protocol);
        };
        let ack = Frame::HelloAck {
            version: protocol::VERSION,
            accepted_capabilities: capabilities & protocol::CAP_PADDING,
        };
        state
            .apply(Direction::Send, &ack)
            .map_err(|_| ServerError::Protocol)?;
        outgoing.send(&ack).await?;
        if let Some(padding) = context.padding_frame(capabilities & protocol::CAP_PADDING)? {
            state
                .apply(Direction::Send, &padding)
                .map_err(|_| ServerError::Protocol)?;
            outgoing.send(&padding).await?;
        }
        let open = loop {
            let frame = incoming.next().await?.ok_or(ServerError::Protocol)?;
            state
                .apply(Direction::Receive, &frame)
                .map_err(|_| ServerError::Protocol)?;
            if matches!(frame, Frame::Padding(_)) {
                tokio::task::yield_now().await;
                continue;
            }
            break frame;
        };
        match open {
            Frame::OpenTcp { address, port } | Frame::OpenUdp { address, port } => {
                Ok::<_, ServerError>((address, port))
            }
            _ => Err(ServerError::Protocol),
        }
    })
    .await
    .map_err(|_| ServerError::TimedOut)??;
    let (address, port) = opened;
    event!(
        W,
        Trace,
        "hello_and_open_validated",
        "session" = Value::Count(session_id)
    );
    let udp = state.udp();
    let dial = tokio::select! {
            biased;
            next = async {
                loop {
                    match incoming.next().await? {
                        Some(frame @ Frame::Padding(_)) => {
                            state.apply(Direction::Receive, &frame).map_err(|_| ServerError::Protocol)?;
                            tokio::task::yield_now().await;
                        }
                        _ => return Err::<(), ServerError>(ServerError::Protocol),
                    }
                }
            } => {
                next?;
                return Err(ServerError::Protocol);
            }
            result = context.dial_open(&address, port, udp, permit, phase) => result,
            error = outgoing.reset() => return Err(error),
    };
    let dial = dial.and_then(|target| {
        if context.open_current(permit, phase) {
            Ok(target)
        } else {
            Err(ErrorCode::PolicyDenied)
        }
    });
    let tcp = match dial {
        Ok(tcp) => tcp,
        Err(code) => {
            event!(
                W,
                Warn,
                "target_dial_rejected",
                "session" = Value::Count(session_id),
                "code" = Value::Count(code as u64)
            );
            let failure = Frame::OpenError(code);
            state
                .apply(Direction::Send, &failure)
                .map_err(|_| ServerError::Protocol)?;
            outgoing.send(&failure).await?;
            return Ok(());
        }
    };
    // Commit OPEN against the exact admitted authorization. Routing revoke
    // also cancels a blocked OPEN_OK write, before any relay is polled.
    state
        .apply(Direction::Send, &Frame::OpenOk)
        .map_err(|_| ServerError::Protocol)?;
    context
        .guard_payload(permit, async {
            // The last full authorization check is the OPEN commitment
            // linearization point. Later auth-only Apply retains the relay.
            if !context.open_current(permit, phase) {
                return Err(ServerError::PolicyDenied);
            }
            context.check_payload(permit)?;
            outgoing.send(&Frame::OpenOk).await?;
            event::<W>(
                Level::Debug,
                "open_ok_sent",
                &[("session", Value::Count(session_id))],
            );
            match tcp {
                crate::udp_relay::Target::Tcp(tcp) => {
                    relay_tcp(tcp, incoming, outgoing, state, session_id, context, permit).await
                }
                crate::udp_relay::Target::Udp(udp) => {
                    relay_udp(udp, incoming, outgoing, state, context, permit).await
                }
            }
        })
        .await
        .map_err(|error| {
            // Once OPEN_OK may have reached the wire, an interrupted frame can
            // never be followed by ABORT. H2 resets instead; H3 always resets.
            if W::H3 || matches!(error, ServerError::TimedOut | ServerError::PolicyDenied) {
                error
            } else {
                ServerError::Http2
            }
        })
}

async fn relay_tcp<R: Reader, W: Writer>(
    tcp: TcpStream,
    incoming: &mut R,
    outgoing: &mut W,
    mut state: Session,
    session_id: u64,
    context: &ServerContext,
    permit: &SessionPermit,
) -> Result<(), ServerError> {
    let traffic = crate::traffic::enter(crate::Role::Server, W::H3);
    let (mut read, mut write) = tcp.into_split();
    let mut rx_state = state.clone();
    let mut tx_state = state.clone();
    let activity = crate::relay_liveness::Activity::new();
    let (download_done, download_finished) = tokio::sync::oneshot::channel();
    let upload = async {
        loop {
            let frame = incoming.next().await?.ok_or(ServerError::Protocol)?;
            rx_state
                .apply(Direction::Receive, &frame)
                .map_err(|_| ServerError::Protocol)?;
            match frame {
                Frame::Padding(_) => tokio::task::yield_now().await,
                Frame::Data(data) => {
                    event!(
                        W,
                        Trace,
                        "upload_frame",
                        "session" = Value::Count(session_id),
                        "bytes" = Value::Count(data.len() as u64)
                    );
                    context.check_payload(permit)?;
                    timeout(FRAME_IDLE_TIMEOUT, write.write_all(&data))
                        .await
                        .map_err(|_| ServerError::TimedOut)?
                        .map_err(|_| ServerError::Io)?;
                    traffic.upload(data.len());
                    activity.data(data.len());
                }
                Frame::Fin => {
                    event!(W, Debug, "upload_fin", "session" = Value::Count(session_id));
                    timeout(FRAME_IDLE_TIMEOUT, write.shutdown())
                        .await
                        .map_err(|_| ServerError::TimedOut)?
                        .map_err(|_| ServerError::Io)?;
                    activity.half_closed();
                    break;
                }
                _ => return Err(ServerError::Protocol),
            }
        }
        // FIN half-closes TCP upload, not the HTTP request itself. Keep
        // watching for reset, trailing frames or request EOF while downloading.
        let tail = crate::relay_liveness::receive_tail(
            async {
                loop {
                    let frame = incoming.next().await?;
                    if let Some(padding @ Frame::Padding(_)) = &frame {
                        if activity.both_finished() {
                            return Err(ServerError::Protocol);
                        }
                        rx_state
                            .apply(Direction::Receive, padding)
                            .map_err(|_| ServerError::Protocol)?;
                        tokio::task::yield_now().await;
                        continue;
                    }
                    return Ok(frame);
                }
            },
            download_finished,
            ServerError::TimedOut,
        )
        .await?;
        if tail.is_some() {
            return Err(ServerError::Protocol);
        }
        Ok::<(), ServerError>(())
    };
    let download = async {
        let mut buffer = [0u8; crate::relay_batch::MAX_BATCH];
        let mut batch = crate::relay_batch::ReadyBatch::default();
        loop {
            let size = tokio::select! {
                result = batch.read(&mut read, &mut buffer) => {
                    result.map_err(|_| ServerError::Io)?
                }
                error = outgoing.reset() => return Err(error),
            };
            let frame = if size == 0 {
                Frame::Fin
            } else {
                Frame::Data(buffer[..size].to_vec())
            };
            event!(
                W,
                Trace,
                "download_frame",
                "session" = Value::Count(session_id),
                "bytes" = Value::Count(size as u64),
                "fin" = Value::Flag(size == 0)
            );
            tx_state
                .apply(Direction::Send, &frame)
                .map_err(|_| ServerError::Protocol)?;
            context.check_payload(permit)?;
            outgoing.send(&frame).await?;
            if size == 0 {
                activity.half_closed();
                let _ = download_done.send(());
                return Ok::<(), ServerError>(());
            }
            traffic.download(size);
            activity.data(size);
        }
    };

    activity
        .run(upload, download, ServerError::TimedOut)
        .await?;
    state
        .apply(Direction::Receive, &Frame::Fin)
        .map_err(|_| ServerError::Protocol)?;
    state
        .apply(Direction::Send, &Frame::Fin)
        .map_err(|_| ServerError::Protocol)?;
    state.finish().map_err(|_| ServerError::Protocol)
}

async fn relay_udp<R: Reader, W: Writer>(
    socket: tokio::net::UdpSocket,
    incoming: &mut R,
    outgoing: &mut W,
    state: Session,
    context: &ServerContext,
    permit: &SessionPermit,
) -> Result<(), ServerError> {
    let traffic = crate::traffic::enter_udp(crate::Role::Server, W::H3, false);
    let mut rx_state = state.clone();
    let mut tx_state = state;
    let activity = crate::udp_relay::Activity::new();
    let writing = std::sync::atomic::AtomicBool::new(false);
    let upload = async {
        loop {
            let frame = incoming.next().await?.ok_or(ServerError::Protocol)?;
            rx_state
                .apply(Direction::Receive, &frame)
                .map_err(|_| ServerError::Protocol)?;
            match frame {
                Frame::Datagram(data) => {
                    context.check_payload(permit)?;
                    crate::udp_relay::send_datagram(&socket, &data)
                        .await
                        .map_err(|_| ServerError::Io)?;
                    traffic.upload(data.len());
                    activity.touch();
                }
                Frame::Padding(_) => tokio::task::yield_now().await,
                Frame::Fin => {
                    // H3 must observe request EOF before STOP_SENDING; H2
                    // already terminates on protocol FIN.
                    if W::H3
                        && timeout(CLOSE_TIMEOUT, incoming.next())
                            .await
                            .map_err(|_| ServerError::TimedOut)??
                            .is_some()
                    {
                        return Err(ServerError::Protocol);
                    }
                    return Ok::<(), ServerError>(());
                }
                _ => return Err(ServerError::Protocol),
            }
        }
    };
    let download = async {
        let mut buf = vec![0; crate::protocol::MAX_DATAGRAM + 1];
        loop {
            let n = tokio::select! {
                result = socket.recv(&mut buf) => result.map_err(|_| ServerError::Io)?,
                error = outgoing.reset() => return Err(error),
            };
            if n > crate::protocol::MAX_DATAGRAM {
                continue;
            }
            let frame = Frame::Datagram(buf[..n].to_vec());
            tx_state
                .apply(Direction::Send, &frame)
                .map_err(|_| ServerError::Protocol)?;
            writing.store(true, std::sync::atomic::Ordering::Relaxed);
            context.check_payload(permit)?;
            outgoing.send(&frame).await?;
            writing.store(false, std::sync::atomic::Ordering::Relaxed);
            traffic.download(n);
            activity.touch();
        }
        #[allow(unreachable_code)]
        Ok::<(), ServerError>(())
    };
    // UDP FIN terminates the association (no TCP-style half close).
    let result = tokio::select! { result=upload=>result, result=download=>result, ()=activity.expire()=>Ok(()) };
    if writing.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(ServerError::TimedOut);
    }
    result?;
    let frame = Frame::Fin;
    tx_state
        .apply(Direction::Send, &frame)
        .map_err(|_| ServerError::Protocol)?;
    context.check_payload(permit)?;
    outgoing.send(&frame).await?;
    Ok(())
}
