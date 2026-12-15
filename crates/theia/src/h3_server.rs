//! Authenticated production H3 request handling.
//! Reuses H2's inbound context, admission, authorization, quota and DNS ACL.
use crate::{
    diagnostics::{self, Value},
    protocol::Frame,
    server::{self, GenerationPhase, ServerContext, ServerError},
    xhttp::frame_reader::{FrameQueue, H3ReadError},
};
use bytes::Bytes;
use h3::{error::Code, quic, server::RequestStream};
use http::{Request, Response, StatusCode};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::{sync::watch, task::JoinSet, time::timeout};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_HANDLERS: usize = crate::transport_policy::MAX_BIDI_STREAMS as usize;

type Stream<S> = RequestStream<S, Bytes>;

// Every native connection enters the same authenticated request handlers.
trait CarrierStream: quic::BidiStream<Bytes> + quic::RecvStream<Buf = Bytes> + Send + 'static {}
impl<S: quic::BidiStream<Bytes> + quic::RecvStream<Buf = Bytes> + Send + 'static> CarrierStream
    for S
{
}

/// Prepared own-TLS material for the native listener. No keys are re-read
/// on same-port rotation or rollback.
#[derive(Clone)]
pub(crate) struct OwnTlsConfig {
    native: crate::quic_core::handshake_udp::Config,
}

impl OwnTlsConfig {
    pub(crate) fn from_native(native: crate::quic_core::handshake_udp::Config) -> Self {
        Self { native }
    }

    pub(crate) fn new(
        certificates: Vec<rustls_pki_types::CertificateDer<'static>>,
        key: rustls_pki_types::PrivateKeyDer<'static>,
    ) -> Result<Self, crate::quic_transport::QuicError> {
        let factory = crate::h2_btls::Server::for_carrier(
            &certificates,
            &key,
            crate::transport_policy::Carrier::H3,
        )
        .map_err(|_| crate::quic_transport::QuicError::Configuration)?;
        Ok(Self {
            native: crate::quic_core::handshake_udp::Config::Boring {
                server: true,
                factory: Arc::new(move || factory.ssl().map_err(|_| ())),
            },
        })
    }
}

/// Clones are configuration handles, not additional owners of the live UDP
/// socket. The socket is moved exactly once into the serving generation.
#[derive(Clone)]
pub enum OwnTlsEndpoint {
    Native {
        socket: Arc<Mutex<Option<std::net::UdpSocket>>>,
        config: Arc<RwLock<crate::quic_core::handshake_udp::Config>>,
        scope: crate::quic_core::scope::NetworkScope,
        local: SocketAddr,
    },
}

impl OwnTlsEndpoint {
    pub(crate) fn bind(
        bind: SocketAddr,
        tls: OwnTlsConfig,
    ) -> Result<Self, crate::quic_transport::QuicError> {
        use crate::quic_transport::QuicError;
        let scope = crate::quic_core::scope::NetworkScope::listener(bind.ip())
            .ok_or(QuicError::Configuration)?;
        let socket = crate::routing::carrier_socket::bind_std_udp_listener(bind)
            .map_err(|_| QuicError::Bind)?;
        let local = socket.local_addr().map_err(|_| QuicError::Bind)?;
        Ok(Self::Native {
            socket: Arc::new(Mutex::new(Some(socket))),
            config: Arc::new(RwLock::new(tls.native)),
            scope,
            local,
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        let Self::Native { local, .. } = self;
        Ok(*local)
    }

    pub(crate) fn set_server_config(&self, tls: OwnTlsConfig) {
        match self {
            Self::Native { config, .. } => {
                // Publication is an infallible pointer replacement. No user
                // code runs while this lock is held, and existing handshakes
                // keep the exact immutable configuration they selected.
                *config.write().unwrap_or_else(|e| e.into_inner()) = tls.native;
            }
        }
    }

    pub(crate) async fn serve(self, context: Arc<ServerContext>) -> Result<(), ServerError> {
        let (_owner, phase) = watch::channel(GenerationPhase::Active);
        self.serve_generation(context, phase).await
    }

    pub(crate) async fn serve_generation(
        self,
        context: Arc<ServerContext>,
        mut phase: watch::Receiver<GenerationPhase>,
    ) -> Result<(), ServerError> {
        match self {
            Self::Native {
                socket,
                config,
                scope,
                local,
            } => {
                if !server::await_generation_activation(&mut phase).await {
                    return Ok(());
                }
                let socket = socket
                    .lock()
                    .map_err(|_| ServerError::Io)?
                    .take()
                    .ok_or(ServerError::Io)?;
                let socket =
                    tokio::net::UdpSocket::from_std(socket).map_err(|_| ServerError::Io)?;
                if socket.local_addr().map_err(|_| ServerError::Io)? != local {
                    return Err(ServerError::Io);
                }
                serve_native_generation(socket, scope, config, context, phase).await
            }
        }
    }
}

async fn serve_native_generation(
    socket: tokio::net::UdpSocket,
    scope: crate::quic_core::scope::NetworkScope,
    config: Arc<RwLock<crate::quic_core::handshake_udp::Config>>,
    context: Arc<ServerContext>,
    mut phase: watch::Receiver<GenerationPhase>,
) -> Result<(), ServerError> {
    use crate::quic_core::{handshake_udp, listener::Listener, negotiation::VersionPolicy};
    let mut listener = Listener::with_scope(socket, 128, VersionPolicy::both(), scope)
        .map_err(|_| ServerError::Io)?;
    crate::diag!(Info, "server.h3", "listener_active");
    let mut connections = JoinSet::new();
    loop {
        if *phase.borrow() == GenerationPhase::Drain {
            break;
        }
        tokio::select! {
            biased;
            change = phase.changed() => {
                if change.is_err() || *phase.borrow() == GenerationPhase::Drain {
                    break;
                }
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
            incoming = listener.accept() => {
                let candidate = incoming.map_err(|_| ServerError::Io)?;
                let connection_id = diagnostics::next_id();
                crate::diag!(Trace, "server.h3", "quic_incoming", "connection" = Value::Count(connection_id));
                let Some(slot) = context.connection_slot() else {
                    crate::diag!(Warn, "server.h3", "connection_quota_rejected", "connection" = Value::Count(connection_id));
                    continue;
                };
                let tls = config.read().unwrap_or_else(|e| e.into_inner()).clone();
                let context = context.clone();
                let phase = phase.clone();
                connections.spawn(async move {
                    let _slot = slot;
                    if let Ok(Ok(session)) = timeout(HANDSHAKE_TIMEOUT, handshake_udp::accept_config(candidate, tls, handshake_udp::Congestion::Bbr)).await {
                        crate::diag!(Debug, "server.h3", "quic_verified", "connection" = Value::Count(connection_id));
                        let _ = run_native_session(session, context, phase).await;
                    } else {
                        crate::diag!(Warn, "server.h3", "quic_tls_handshake_rejected", "connection" = Value::Count(connection_id));
                    }
                });
            }
        }
    }
    listener
        .stop_accepting()
        .await
        .map_err(|_| ServerError::Io)?;
    crate::diag!(Info, "server.h3", "generation_draining");
    let _ = timeout(server::GENERATION_DRAIN, async {
        while !connections.is_empty() {
            tokio::select! {
                _ = connections.join_next() => {},
                incoming = listener.accept() => {
                    if incoming.is_err() { break; }
                }
            }
        }
    })
    .await;
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    Ok(())
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn admitted_h3_streams_survive_loopback_socket_rebind() {
        admitted_h3_streams_survive_rebind(false).await;
    }

    #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn admitted_h3_streams_survive_registered_native_migration() {
        admitted_h3_streams_survive_rebind(true).await;
    }

    async fn admitted_h3_streams_survive_rebind(registered: bool) {
        use crate::{
            config::{Inbound, ServerPolicy, User},
            h3_client::H3Client,
            protocol::Address,
        };
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        use sha2::{Digest, Sha256};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn exchange(
            app: &mut tokio::io::DuplexStream,
            origin: &mut tokio::net::TcpStream,
            marker: u8,
        ) {
            let up = [marker; 32];
            let down = [!marker; 32];
            let mut observed = [0; 32];
            app.write_all(&up).await.unwrap();
            origin.read_exact(&mut observed).await.unwrap();
            assert_eq!(observed, up);
            origin.write_all(&down).await.unwrap();
            app.read_exact(&mut observed).await.unwrap();
            assert_eq!(observed, down);
        }

        timeout(Duration::from_secs(12), async {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let der = cert.cert.der().clone();
            let key = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
            let mut roots = crate::pki::TrustRoots::empty();
            roots.add(der.clone()).unwrap();
            let endpoint = crate::quic_transport::server_endpoint(
                "127.0.0.1:0".parse().unwrap(),
                vec![der],
                key.into(),
            )
            .unwrap();
            let remote = endpoint.local_addr().unwrap();
            let token = [0x42; 32];
            let inbound = Inbound {
                id: "test".into(),
                path_prefix: Some("/v1/theia-example".into()),
                allowed_user_ids: vec!["client".into()],
                h2_listen: "127.0.0.1:0".into(),
                quic_listen: remote.to_string(),
                server_name: "localhost".into(),
                tls_cert: "unused".into(),
                security_mode: Default::default(),
                reality: None,
                tls_key: "unused".into(),
            };
            let user = User {
                id: "client".into(),
                token_sha256: format!("{:x}", Sha256::digest(token)),
                disabled: false,
            };
            let policy = ServerPolicy {
                routing: None,
                allow_private_ips: true,
                max_connections_per_user: 8,
                max_connections_total: 8,
                connect_timeout_ms: 2000,
            };
            let context = Arc::new(ServerContext::new(&inbound, &[user], &policy));
            let mut servers = JoinSet::new();
            servers.spawn(serve(endpoint, context));
            let client = H3Client::new(remote, "localhost", &URL_SAFE_NO_PAD.encode(token), roots)
                .unwrap()
                .with_connection_pool();
            let digest =
                crate::routing::snapshot::Snapshot::build("theia-example", 1, &[], &[], &[])
                    .unwrap()
                    .0
                    .digest();
            let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = target.local_addr().unwrap().port();
            use crate::routing::carrier_socket::{self, Registrar};
            #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
            let owner =
                registered.then(|| Arc::new(carrier_socket::migration_fixture::Owner::default()));
            #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
            let registrar: Option<Arc<dyn Registrar>> =
                owner.clone().map(|value| value as Arc<dyn Registrar>);
            #[cfg(not(any(target_os = "linux", all(windows, target_arch = "x86_64"))))]
            let registrar: Option<Arc<dyn Registrar>> = None;
            let open = || {
                carrier_socket::scope(
                    registrar.clone(),
                    client.open(Address::V4([127, 0, 0, 1]), port, digest),
                )
            };

            let anchor = open().await.unwrap();
            let (anchor_origin, _) = target.accept().await.unwrap();
            let mut lanes = Vec::new();
            let mut relays = JoinSet::new();
            for marker in [1, 2] {
                let tunnel = open().await.unwrap();
                assert!(anchor.shares_transport_with(&tunnel));
                let (mut origin, _) = target.accept().await.unwrap();
                let (mut app, local) = tokio::io::duplex(128);
                relays.spawn(tunnel.relay(local));
                exchange(&mut app, &mut origin, marker).await;
                lanes.push((app, origin));
            }

            if registered {
                // Both the original and the replacement are real bound
                // UDP sockets. The fixture models registrar ownership,
                // not actual WFP filters. Use the production H3 command.
                #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
                {
                    let owner = owner.as_ref().unwrap();
                    let before = owner.tuples.lock().unwrap().clone();
                    assert_eq!(before.len(), 1);
                    assert!(anchor.migrate_native().await.is_err());
                    let foreign = Arc::new(carrier_socket::migration_fixture::Owner::default());
                    assert!(
                        carrier_socket::scope(Some(foreign.clone()), anchor.migrate_native())
                            .await
                            .is_err()
                    );
                    assert!(foreign.tuples.lock().unwrap().is_empty());
                    assert_eq!(*owner.tuples.lock().unwrap(), before);
                    carrier_socket::scope(registrar.clone(), anchor.migrate_native())
                        .await
                        .unwrap();
                    let after = owner.tuples.lock().unwrap().clone();
                    assert_eq!(after.len(), 1);
                    let &(old, old_peer) = before.iter().next().unwrap();
                    let &(new, new_peer) = after.iter().next().unwrap();
                    assert_ne!(old, new);
                    assert_eq!(old.ip(), new.ip());
                    assert_eq!(old_peer, new_peer);
                    assert_eq!(new_peer, remote);
                }
            } else {
                // Preserve the existing unscoped controlled-rebind test.
                let replacement = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                replacement.set_nonblocking(true).unwrap();
                anchor.rebind_for_test(replacement).await.unwrap();
            }

            let (app, local) = tokio::io::duplex(128);
            relays.spawn(anchor.relay(local));
            lanes.push((app, anchor_origin));
            for (index, (app, origin)) in lanes.iter_mut().enumerate() {
                exchange(app, origin, 10 + index as u8).await;
                app.shutdown().await.unwrap();
                let mut tail = Vec::new();
                origin.read_to_end(&mut tail).await.unwrap();
                assert!(tail.is_empty());
                origin.shutdown().await.unwrap();
                app.read_to_end(&mut tail).await.unwrap();
                assert!(tail.is_empty());
            }
            while let Some(result) = relays.join_next().await {
                result.unwrap().unwrap();
            }
        })
        .await
        .expect("bounded native own-TLS H3 rebind fixture");
    }

    #[tokio::test]
    async fn concrete_own_tls_uses_native_and_prebinds_once() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
        let config = OwnTlsConfig::new(vec![cert.cert.der().clone()], key.into()).unwrap();
        let endpoint =
            OwnTlsEndpoint::bind("127.0.0.1:0".parse().unwrap(), config.clone()).unwrap();
        let OwnTlsEndpoint::Native { local, socket, .. } = &endpoint;
        let address = *local;
        assert!(std::net::UdpSocket::bind(address).is_err());
        endpoint.set_server_config(config);
        let clone = endpoint.clone();
        let prepared = socket.lock().unwrap().take().unwrap();
        assert!(socket.lock().unwrap().is_none());
        drop(prepared);
        assert!(std::net::UdpSocket::bind(address).is_ok());
        drop(clone);
    }
}

/// Start the native server on a previously prepared UDP bind.
pub async fn serve(
    endpoint: OwnTlsEndpoint,
    context: Arc<ServerContext>,
) -> Result<(), ServerError> {
    endpoint.serve(context).await
}

/// Experimental loopback entry point; no external listener or configuration
/// switch. Requires TLS exporter material even for own-TLS; raw fixed-key
/// sessions cannot enter the shared admission/relay handlers.
pub async fn run_native_lab(
    session: crate::quic_core::endpoint::LabSession,
    context: Arc<ServerContext>,
) -> Result<(), ServerError> {
    let peer = session.peer_addr().ip();
    // REALITY dispatch and pinned-identity admission are not yet integrated.
    if !peer.is_loopback() || !context.allows_native_lab() {
        return Err(ServerError::Io);
    }
    let _slot = context.connection_slot().ok_or(ServerError::Io)?;
    let (_owner, phase) = watch::channel(GenerationPhase::Active);
    run_native_session(session, context, phase).await
}

/// Explicit pinned-address own-TLS trial, not wired to runtime selection.
/// The common context enforces connection and request quotas before relay.
/// On shutdown refuse new connections and drain existing H3 streams.
pub async fn serve_native_pinned<F>(
    socket: tokio::net::UdpSocket,
    scope: crate::quic_core::scope::NetworkScope,
    tls: crate::quic_core::handshake_udp::Config,
    context: Arc<ServerContext>,
    shutdown: F,
) -> Result<(), ServerError>
where
    F: std::future::Future<Output = ()> + Send,
{
    if !scope.is_pinned() {
        return Err(ServerError::Io);
    }
    serve_native_scoped(socket, scope, tls, context, shutdown).await
}

/// Explicit own-TLS external listener, bound to one concrete IP. Clients
/// are not restricted to a predeclared IP. This is not yet a runtime
/// backend selector; callers must opt in and perform independent acceptance.
pub async fn serve_native_external<F>(
    socket: tokio::net::UdpSocket,
    tls: crate::quic_core::handshake_udp::Config,
    context: Arc<ServerContext>,
    shutdown: F,
) -> Result<(), ServerError>
where
    F: std::future::Future<Output = ()> + Send,
{
    let local = socket.local_addr().map_err(|_| ServerError::Io)?;
    let scope = crate::quic_core::scope::NetworkScope::external_server(local.ip())
        .ok_or(ServerError::Io)?;
    serve_native_scoped(socket, scope, tls, context, shutdown).await
}

async fn serve_native_scoped<F>(
    socket: tokio::net::UdpSocket,
    scope: crate::quic_core::scope::NetworkScope,
    tls: crate::quic_core::handshake_udp::Config,
    context: Arc<ServerContext>,
    shutdown: F,
) -> Result<(), ServerError>
where
    F: std::future::Future<Output = ()> + Send,
{
    use crate::quic_core::{handshake_udp, listener::Listener, negotiation::VersionPolicy};
    if !context.allows_native_lab() {
        return Err(ServerError::Io);
    }
    let mut listener = Listener::with_scope(socket, 128, VersionPolicy::both(), scope)
        .map_err(|_| ServerError::Io)?;
    let (owner, phase) = watch::channel(GenerationPhase::Active);
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            _ = connections.join_next(), if !connections.is_empty() => {},
            incoming = listener.accept() => {
                let candidate = incoming.map_err(|_| ServerError::Io)?;
                let Some(slot) = context.connection_slot() else { continue; };
                let context = context.clone();
                let tls = tls.clone();
                let phase = phase.clone();
                connections.spawn(async move {
                    let _slot = slot;
                    if let Ok(session) = handshake_udp::accept(candidate, tls).await {
                        let _ = run_native_session(session, context, phase).await;
                    }
                });
            }
        }
    }
    listener
        .stop_accepting()
        .await
        .map_err(|_| ServerError::Io)?;
    let _ = owner.send(GenerationPhase::Drain);
    let _ = timeout(server::GENERATION_DRAIN, async {
        while !connections.is_empty() {
            tokio::select! {
                _ = connections.join_next() => {},
                incoming = listener.accept() => { if incoming.is_err() { break; } }
            }
        }
    })
    .await;
    Ok(())
}

pub(crate) async fn run_native_session(
    session: crate::quic_core::endpoint::LabSession,
    context: Arc<ServerContext>,
    phase: watch::Receiver<GenerationPhase>,
) -> Result<(), ServerError> {
    let peer = session.peer_addr().ip();
    let (transport, key) = crate::quic_core::h3_adapter::NativeConnection::start(session)
        .map_err(|_| ServerError::Io)?;
    let _driver = transport.driver_guard();
    let mut closed = transport.closed_signal();
    let mut drained = closed.clone();
    let binding = if context.requires_channel_binding() {
        Some(Arc::new(crate::channel_binding::Admission::new(key)))
    } else {
        None
    };
    run_h3(transport, context, phase, peer, binding, async move {
        let _ = closed.changed().await;
    })
    .await;
    // Keep the connection quota and listener ownership during the native
    // driver's closing/draining period, not merely until H3 drops.
    let _ = timeout(server::GENERATION_DRAIN, drained.changed()).await;
    Ok(())
}

async fn run_h3<C, F>(
    transport: C,
    context: Arc<ServerContext>,
    mut phase: watch::Receiver<GenerationPhase>,
    peer: IpAddr,
    binding: Option<Arc<crate::channel_binding::Admission>>,
    closed: F,
) where
    C: quic::Connection<Bytes> + 'static,
    C::BidiStream: CarrierStream,
    <C::BidiStream as quic::BidiStream<Bytes>>::SendStream: Send + 'static,
    <C::BidiStream as quic::BidiStream<Bytes>>::RecvStream:
        quic::RecvStream<Buf = Bytes> + Send + 'static,
    F: std::future::Future<Output = ()>,
{
    tokio::pin!(closed);
    let mut builder = h3::server::builder();
    builder.max_field_section_size(u64::from(crate::transport_policy::MAX_HEADER_LIST_BYTES));
    let Ok(Ok(mut h3)) = timeout(HANDSHAKE_TIMEOUT, builder.build::<_, Bytes>(transport)).await
    else {
        crate::diag!(Warn, "server.h3", "h3_handshake_failed_or_timeout");
        return;
    };
    crate::diag!(Trace, "server.h3", "h3_connection_ready");
    let mut handlers = JoinSet::new();
    let pair = Arc::new(crate::split_http::Pair::new());
    let mut draining = false;
    loop {
        // Keep driving the control stream after GOAWAY. Existing admitted
        // streams have their own handlers and retain their context.
        let idle = handlers.is_empty();
        let request = tokio::select! {
            biased;
            _ = server::await_generation_drain(&mut phase), if !draining => {
                if !matches!(timeout(CLOSE_TIMEOUT, h3.shutdown(0)).await, Ok(Ok(()))) {
                    break;
                }
                draining = true;
                continue;
            }
            _ = handlers.join_next(), if !idle => continue,
            request = h3.accept(), if handlers.len() < MAX_HANDLERS => request,
            _ = &mut closed => break,
            _ = tokio::time::sleep(IDLE_TIMEOUT), if idle => break,
        };
        let resolver = match request {
            Ok(Some(resolver)) => resolver,
            Ok(None) if draining => {
                // Do not drop already-admitted streams when the H3 accept
                // side reports no further requests. The transport drives DATA/FIN.
                while handlers.join_next().await.is_some() {}
                let _ = timeout(CLOSE_TIMEOUT, &mut closed).await;
                break;
            }
            _ => break,
        };
        if draining || server::generation_draining(&phase) {
            // Resolve only to reject the HTTP stream; no bearer or OPEN.
            if let Ok(Ok((_, mut stream))) =
                timeout(CLOSE_TIMEOUT, resolver.resolve_request()).await
            {
                stream.stop_stream(Code::H3_REQUEST_REJECTED);
                stream.stop_sending(Code::H3_REQUEST_REJECTED);
            }
            continue;
        }
        let context = context.clone();
        let pair = pair.clone();
        let binding = binding.clone();
        let phase = phase.clone();
        handlers.spawn(async move {
            let Ok(Ok((request, stream))) =
                timeout(HANDSHAKE_TIMEOUT, resolver.resolve_request()).await
            else {
                crate::diag!(Warn, "server.h3", "request_headers_failed_or_timeout");
                return;
            };
            if context.is_routing_request(&request) {
                handle_routing(request, stream, &context, peer, binding.as_deref()).await;
            } else if context.is_descriptor_request(&request) {
                handle_descriptor(request, stream, &context, peer).await;
            } else if context.accepts_split(&request) {
                handle_split_request(
                    request,
                    stream,
                    &context,
                    peer,
                    &pair,
                    binding.as_deref(),
                    &phase,
                )
                .await;
            } else {
                handle_request(request, stream, &context, peer, binding.as_deref(), &phase).await;
            }
        });
    }
}

async fn handle_descriptor<S: CarrierStream>(
    request: Request<()>,
    mut stream: Stream<S>,
    context: &ServerContext,
    peer: IpAddr,
) {
    let (_permit, signed) = match context.authorize_descriptor(&request, peer) {
        Ok(value) => value,
        Err(status) => {
            reject_split(&mut stream, status).await;
            return;
        }
    };
    let empty = timeout(HANDSHAKE_TIMEOUT, async {
        stream.recv_data().await.is_ok_and(|data| data.is_none())
            && stream
                .recv_trailers()
                .await
                .is_ok_and(|trailers| trailers.is_none())
    })
    .await
    .unwrap_or(false);
    if !empty {
        reject_split(&mut stream, StatusCode::BAD_REQUEST).await;
        return;
    }
    let Ok(response) = Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/octet-stream")
        .header(http::header::CONTENT_LENGTH, signed.len().to_string())
        .body(())
    else {
        return;
    };
    if !matches!(
        timeout(CLOSE_TIMEOUT, async {
            stream
                .send_response(context.pad_response(response)?)
                .await
                .map_err(|_| ServerError::Io)?;
            stream
                .send_data(Bytes::copy_from_slice(signed.as_bytes()))
                .await
                .map_err(|_| ServerError::Io)?;
            stream.finish().await.map_err(|_| ServerError::Io)
        })
        .await,
        Ok(Ok(()))
    ) {
        stream.stop_stream(Code::H3_REQUEST_CANCELLED);
        stream.stop_sending(Code::H3_REQUEST_CANCELLED);
    }
}

async fn handle_routing<S: CarrierStream>(
    request: Request<()>,
    mut stream: Stream<S>,
    context: &ServerContext,
    peer: IpAddr,
    binding: Option<&crate::channel_binding::Admission>,
) {
    let (_permit, publication) = match context.authorize_routing(&request, peer) {
        Ok(value) => value,
        Err(status) => {
            reject_split(&mut stream, status).await;
            return;
        }
    };
    if !crate::channel_binding::admit(binding, &[&request]) {
        reject_split(&mut stream, StatusCode::UNAUTHORIZED).await;
        return;
    }
    let empty = timeout(HANDSHAKE_TIMEOUT, async {
        stream.recv_data().await.is_ok_and(|data| data.is_none())
            && stream
                .recv_trailers()
                .await
                .is_ok_and(|trailers| trailers.is_none())
    })
    .await
    .unwrap_or(false);
    if !empty {
        reject_split(&mut stream, StatusCode::BAD_REQUEST).await;
        return;
    }
    let signed = match context
        .routing_response(&publication, request.headers())
        .await
    {
        Ok(bytes) => bytes,
        Err(status) => {
            reject_split(&mut stream, status).await;
            return;
        }
    };
    let Ok(response) = Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CONTENT_TYPE, "application/octet-stream")
        .header(http::header::CONTENT_LENGTH, signed.len().to_string())
        .body(())
    else {
        return;
    };
    if !matches!(
        timeout(crate::routing::exchange::TRANSFER_TIMEOUT, async {
            stream
                .send_response(context.pad_response(response)?)
                .await
                .map_err(|_| ServerError::Io)?;
            for chunk in signed.chunks(64 * 1024) {
                stream
                    .send_data(Bytes::copy_from_slice(chunk))
                    .await
                    .map_err(|_| ServerError::Io)?;
            }
            stream.finish().await.map_err(|_| ServerError::Io)
        })
        .await,
        Ok(Ok(()))
    ) {
        stream.stop_stream(Code::H3_REQUEST_CANCELLED);
        stream.stop_sending(Code::H3_REQUEST_CANCELLED);
    }
}

async fn handle_request<S: CarrierStream>(
    request: Request<()>,
    mut stream: Stream<S>,
    context: &ServerContext,
    peer: IpAddr,
    binding: Option<&crate::channel_binding::Admission>,
    phase: &watch::Receiver<GenerationPhase>,
) where
    <S as quic::BidiStream<Bytes>>::SendStream: Send,
    <S as quic::BidiStream<Bytes>>::RecvStream: quic::RecvStream<Buf = Bytes> + Send,
{
    let session_id = diagnostics::next_id();
    crate::diag!(
        Trace,
        "server.h3",
        "request_received",
        "session" = Value::Count(session_id)
    );
    let permit = match context.authorize_request(&request, peer, binding) {
        Ok(permit) => permit,
        Err(status) => {
            crate::diag!(
                Warn,
                "server.h3",
                "authorization_rejected",
                "session" = Value::Count(session_id),
                "http_status" = Value::Count(u64::from(status.as_u16()))
            );
            let _ = timeout(CLOSE_TIMEOUT, respond(&mut stream, status)).await;
            let _ = timeout(CLOSE_TIMEOUT, stream.finish()).await;
            // Refuse further body bytes without accepting a tunnel.
            stream.stop_sending(Code::H3_REQUEST_CANCELLED);
            return;
        }
    };
    crate::diag!(
        Debug,
        "server.h3",
        "authorized",
        "session" = Value::Count(session_id)
    );
    if !matches!(
        timeout(CLOSE_TIMEOUT, respond_admitted(&mut stream, context)).await,
        Ok(Ok(()))
    ) {
        stream.stop_stream(Code::H3_REQUEST_CANCELLED);
        stream.stop_sending(Code::H3_REQUEST_CANCELLED);
        return;
    }

    let (tx, rx) = stream.split();
    relay_request(tx, rx, context, session_id, &permit, phase).await;
    drop(permit);
}

type SplitPair<S> = crate::split_http::Pair<(Request<()>, Stream<S>)>;

async fn reject_split<S: CarrierStream>(stream: &mut Stream<S>, status: StatusCode) {
    let _ = timeout(CLOSE_TIMEOUT, respond(stream, status)).await;
    let _ = timeout(CLOSE_TIMEOUT, stream.finish()).await;
    stream.stop_sending(Code::H3_REQUEST_CANCELLED);
}

async fn handle_split_request<S: CarrierStream>(
    request: Request<()>,
    mut stream: Stream<S>,
    context: &ServerContext,
    peer: IpAddr,
    pair: &SplitPair<S>,
    binding: Option<&crate::channel_binding::Admission>,
    phase: &watch::Receiver<GenerationPhase>,
) where
    <S as quic::BidiStream<Bytes>>::SendStream: Send,
    <S as quic::BidiStream<Bytes>>::RecvStream: quic::RecvStream<Buf = Bytes> + Send,
{
    let Some(leg) = context.split_leg(&request) else {
        reject_split(&mut stream, StatusCode::NOT_FOUND).await;
        return;
    };
    let Some(id) = crate::split_http::pair_id(&request) else {
        reject_split(&mut stream, StatusCode::BAD_REQUEST).await;
        return;
    };
    let mut drain = phase.clone();
    let paired = tokio::select! {
        biased;
        _ = server::await_generation_drain(&mut drain) => None,
        result = pair.join(id, leg, (request, stream)) => result,
    };
    let Some(((upload, mut up), (download, mut down))) = paired else {
        return;
    };
    let permit = match context.authorize_split_pair(&upload, &download, peer, binding) {
        Ok(permit) => permit,
        Err(status) => {
            reject_split(&mut up, status).await;
            reject_split(&mut down, status).await;
            return;
        }
    };
    let empty = tokio::select! {
        biased;
        _ = server::await_generation_drain(&mut drain) => return,
        result = timeout(HANDSHAKE_TIMEOUT, async {
        down.recv_data().await.is_ok_and(|value| value.is_none())
            && down
                .recv_trailers()
                .await
                .is_ok_and(|value| value.is_none())
    }) => result.unwrap_or(false),
    };
    if !empty {
        reject_split(&mut up, StatusCode::BAD_REQUEST).await;
        reject_split(&mut down, StatusCode::BAD_REQUEST).await;
        return;
    }
    if !matches!(
        timeout(CLOSE_TIMEOUT, async {
            respond_admitted(&mut up, context).await?;
            up.finish().await.map_err(|_| ServerError::Io)?;
            respond_admitted(&mut down, context).await
        })
        .await,
        Ok(Ok(()))
    ) {
        up.stop_stream(Code::H3_REQUEST_CANCELLED);
        up.stop_sending(Code::H3_REQUEST_CANCELLED);
        down.stop_stream(Code::H3_REQUEST_CANCELLED);
        return;
    }
    let (_, rx) = up.split();
    let (tx, _) = down.split();
    relay_request(tx, rx, context, diagnostics::next_id(), &permit, phase).await;
    drop(permit);
}

async fn relay_request<
    T: quic::SendStream<Bytes> + Send,
    R: quic::RecvStream<Buf = Bytes> + Send,
>(
    mut tx: RequestStream<T, Bytes>,
    mut rx: RequestStream<R, Bytes>,
    context: &ServerContext,
    session_id: u64,
    permit: &crate::server::SessionPermit,
    phase: &watch::Receiver<GenerationPhase>,
) {
    // The bounded handshake, dial, send and shared idle deadlines remain.
    // A progressing relay has no absolute session-age limit.
    let result = crate::xhttp::server_session::handle_frames(
        &mut H3Reader {
            decoder: Incoming::default(),
            stream: &mut rx,
        },
        &mut H3Writer(&mut tx),
        context,
        session_id,
        permit,
        phase,
    )
    .await;
    match &result {
        Ok(()) => crate::diag!(
            Info,
            "server.h3",
            "request_completed",
            "session" = Value::Count(session_id)
        ),
        Err(error) => crate::diag!(
            Warn,
            "server.h3",
            "request_relay_failed",
            "session" = Value::Count(session_id),
            "reason" = Value::Label(server::error_kind(*error))
        ),
    }
    if result.is_ok() {
        if !matches!(timeout(CLOSE_TIMEOUT, tx.finish()).await, Ok(Ok(()))) {
            tx.stop_stream(Code::H3_REQUEST_CANCELLED);
        }
        rx.stop_sending(Code::H3_NO_ERROR);
    } else {
        // A cancelled/partial frame must never be followed by new wire bytes.
        tx.stop_stream(Code::H3_REQUEST_CANCELLED);
        rx.stop_sending(Code::H3_REQUEST_CANCELLED);
    }
}

async fn respond_admitted<S: CarrierStream>(
    stream: &mut Stream<S>,
    context: &ServerContext,
) -> Result<(), ServerError> {
    let response = Response::builder()
        .status(StatusCode::OK)
        .body(())
        .map_err(|_| ServerError::Protocol)?;
    stream
        .send_response(context.pad_response(response)?)
        .await
        .map_err(|_| ServerError::Io)
}

async fn respond<S: CarrierStream>(
    stream: &mut Stream<S>,
    status: StatusCode,
) -> Result<(), ServerError> {
    let response = Response::builder()
        .status(status)
        .body(())
        .map_err(|_| ServerError::Protocol)?;
    stream
        .send_response(response)
        .await
        .map_err(|_| ServerError::Io)
}

#[derive(Default)]
struct Incoming {
    frames: FrameQueue,
}

impl Incoming {
    async fn next<S: quic::RecvStream>(
        &mut self,
        stream: &mut RequestStream<S, Bytes>,
    ) -> Result<Option<Frame>, ServerError> {
        self.frames
            .next_h3(
                stream,
                |stream, cx| stream.poll_recv_data(cx),
                |stream, cx| stream.poll_recv_trailers(cx),
                CLOSE_TIMEOUT,
            )
            .await
            .map_err(|error| match error {
                H3ReadError::Protocol => ServerError::Protocol,
                H3ReadError::Transport => ServerError::Io,
                H3ReadError::Timeout => ServerError::TimedOut,
            })
    }
}

async fn send<S: quic::SendStream<Bytes>>(
    stream: &mut RequestStream<S, Bytes>,
    frame: &Frame,
) -> Result<(), ServerError> {
    crate::xhttp::h3_write::send(
        frame,
        IDLE_TIMEOUT,
        move |bytes| async move { stream.send_data(bytes).await },
        ServerError::Protocol,
        ServerError::TimedOut,
        ServerError::Io,
    )
    .await
}

struct H3Reader<'a, R> {
    decoder: Incoming,
    stream: &'a mut RequestStream<R, Bytes>,
}
impl<R: quic::RecvStream<Buf = Bytes> + Send> crate::xhttp::server_session::Reader
    for H3Reader<'_, R>
{
    async fn next(&mut self) -> Result<Option<Frame>, ServerError> {
        self.decoder.next(self.stream).await
    }
}
struct H3Writer<'a, T>(&'a mut RequestStream<T, Bytes>);
impl<T: quic::SendStream<Bytes> + Send> crate::xhttp::server_session::Writer for H3Writer<'_, T> {
    const H3: bool = true;
    async fn send<'a>(&'a mut self, frame: &'a Frame) -> Result<(), ServerError> {
        send(self.0, frame).await
    }
    async fn reset(&mut self) -> ServerError {
        std::future::pending().await
    }
}
