//! Real native CI H3 server regression, using a raw verified H3 client fixture.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rustls_pki_types::PrivatePkcs8KeyDer;
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use theia::pki::TrustRoots as RootCertStore;
use theia::{
    client::ClientError,
    config::{Inbound, ServerPolicy, User},
    h3_client::H3Client,
    h3_server,
    protocol::{Address, ErrorCode},
    server::ServerContext,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
    time::timeout,
};

const TOKEN: [u8; 32] = [0x42; 32];
type ServerTask = JoinHandle<Result<(), theia::server::ServerError>>;

fn token() -> String {
    URL_SAFE_NO_PAD.encode(TOKEN)
}

fn fixture_with_roots(private: bool) -> (SocketAddr, ServerTask, RootCertStore) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = cert.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let bind = "127.0.0.1:0".parse().unwrap();
    let endpoint =
        theia::quic_transport::server_endpoint(bind, vec![der.clone()], key.into()).unwrap();
    let remote = endpoint.local_addr().unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(der).unwrap();
    let server = tokio::spawn(h3_server::serve(endpoint, context(private)));
    (remote, server, roots)
}

fn context(private: bool) -> Arc<ServerContext> {
    let inbound = Inbound {
        id: "test".into(),
        path_prefix: Some("/v1/theia-example".into()),
        allowed_user_ids: vec!["allowed".into()],
        h2_listen: "127.0.0.1:0".into(),
        quic_listen: "127.0.0.1:0".into(),
        server_name: "localhost".into(),
        tls_cert: "unused".into(),
        security_mode: Default::default(),
        reality: None,
        tls_key: "unused".into(),
    };
    let users = [
        User {
            id: "allowed".into(),
            token_sha256: format!("{:x}", Sha256::digest(TOKEN)),
            disabled: false,
        },
        User {
            id: "other".into(),
            token_sha256: format!("{:x}", Sha256::digest([0x43; 32])),
            disabled: false,
        },
    ];
    let policy = ServerPolicy {
        routing: None,
        allow_private_ips: private,
        max_connections_per_user: 8,
        max_connections_total: 8,
        connect_timeout_ms: 2000,
    };
    Arc::new(ServerContext::new(&inbound, &users, &policy))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn production_h3_client_and_server_relay_exact_bytes() {
    timeout(Duration::from_secs(20), async {
        let (remote, server, roots) = fixture_with_roots(true);
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = target.local_addr().unwrap().port();
        let echo = tokio::spawn(async move {
            let (mut tcp, _) = target.accept().await.unwrap();
            let mut early = [0; 5];
            tcp.read_exact(&mut early).await.unwrap();
            tcp.write_all(&early).await.unwrap();
            let mut rest = Vec::new();
            tcp.read_to_end(&mut rest).await.unwrap();
            tcp.write_all(&rest).await.unwrap();
            tcp.shutdown().await.unwrap();
        });
        let client = H3Client::new(remote, "localhost", &token(), roots).unwrap();
        let tunnel = client
            .open(Address::Dns("localhost".into()), port, fixture_digest())
            .await
            .unwrap();
        let (mut app, local) = tokio::io::duplex(4096);
        let relay = tokio::spawn(tunnel.relay(local));
        app.write_all(b"early").await.unwrap();
        let mut reply = [0; 5];
        app.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"early");
        let payload: Vec<_> = (0..256 * 1024).map(|n| (n % 251) as u8).collect();
        app.write_all(&payload).await.unwrap();
        app.shutdown().await.unwrap();
        let mut received = Vec::new();
        app.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, payload);
        relay.await.unwrap().unwrap();
        echo.await.unwrap();
        server.abort();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_h3_client_rejects_tls_bearer_and_acl_failures() {
    timeout(Duration::from_secs(20), async {
        let (remote, server, roots) = fixture_with_roots(false);
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = target.local_addr().unwrap().port();
        let address = Address::V4([127, 0, 0, 1]);
        let wrong_name = H3Client::new(remote, "wrong.example", &token(), roots.clone()).unwrap();
        assert!(matches!(
            wrong_name
                .open(address.clone(), port, fixture_digest())
                .await,
            Err(ClientError::Tls)
        ));
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut unrelated = RootCertStore::empty();
        unrelated.add(cert.cert.der().clone()).unwrap();
        let wrong_ca = H3Client::new(remote, "localhost", &token(), unrelated).unwrap();
        assert!(matches!(
            wrong_ca.open(address.clone(), port, fixture_digest()).await,
            Err(ClientError::Tls)
        ));
        let wrong_bearer = H3Client::new(
            remote,
            "localhost",
            &URL_SAFE_NO_PAD.encode([0x44; 32]),
            roots.clone(),
        )
        .unwrap();
        assert!(matches!(
            wrong_bearer
                .open(address.clone(), port, fixture_digest())
                .await,
            Err(ClientError::Unauthorized)
        ));
        let ungranted = H3Client::new(
            remote,
            "localhost",
            &URL_SAFE_NO_PAD.encode([0x43; 32]),
            roots.clone(),
        )
        .unwrap();
        assert!(matches!(
            ungranted
                .open(address.clone(), port, fixture_digest())
                .await,
            Err(ClientError::Unauthorized)
        ));
        let valid = H3Client::new(remote, "localhost", &token(), roots).unwrap();
        assert!(matches!(
            valid.open(address, port, fixture_digest()).await,
            Err(ClientError::Open(ErrorCode::PolicyDenied))
        ));
        let v6_target = TcpListener::bind("[::1]:0").await.unwrap();
        for (ip, denied_port) in [
            (
                std::net::Ipv6Addr::LOCALHOST,
                v6_target.local_addr().unwrap().port(),
            ),
            ("::ffff:127.0.0.1".parse().unwrap(), port),
        ] {
            assert!(matches!(
                valid
                    .open(Address::V6(ip.octets()), denied_port, fixture_digest())
                    .await,
                Err(ClientError::Open(ErrorCode::PolicyDenied))
            ));
        }
        assert!(timeout(Duration::from_millis(250), target.accept())
            .await
            .is_err());
        assert!(timeout(Duration::from_millis(50), v6_target.accept())
            .await
            .is_err());
        server.abort();
    })
    .await
    .unwrap();
}

#[test]
fn production_h3_client_rejects_invalid_configuration() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let remote = "127.0.0.1:443".parse().unwrap();
    assert!(matches!(
        H3Client::new(remote, "localhost", &token(), RootCertStore::empty()),
        Err(ClientError::Configuration)
    ));
    assert!(matches!(
        H3Client::new(remote, "localhost", &format!("{}=", token()), roots.clone()),
        Err(ClientError::Configuration)
    ));
    assert!(matches!(
        H3Client::new(remote, "127.0.0.1", &token(), roots),
        Err(ClientError::Configuration)
    ));
}

fn native_tls_fixture() -> (theia::quic_core::handshake_udp::Config, RootCertStore) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = cert.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into();
    let tls =
        theia::quic_core::handshake_udp::Config::server(std::slice::from_ref(&der), &key).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(der).unwrap();
    (tls, roots)
}

async fn native_fixture(private: bool) -> (SocketAddr, JoinHandle<()>, RootCertStore) {
    use theia::quic_core::{handshake_udp, listener::Listener};
    let (tls, roots) = native_tls_fixture();
    let mut listener = Listener::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        64,
    )
    .unwrap();
    let remote = listener.local_addr();
    let context = context(private);
    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                incoming = listener.accept() => {
                    let Ok(candidate) = incoming else { break; };
                    let tls = tls.clone();
                    let context = context.clone();
                    tasks.spawn(async move {
                        if let Ok(session) = handshake_udp::accept(candidate, tls).await {
                            let _ = h3_server::run_native_lab(session, context).await;
                        }
                    });
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    });
    (remote, task, roots)
}

async fn exact_relay_sample(client: &H3Client, payload: &[u8]) -> (Duration, Duration) {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = target.local_addr().unwrap().port();
    let echo = tokio::spawn(async move {
        let (mut socket, _) = target.accept().await.unwrap();
        let mut bytes = Vec::new();
        socket.read_to_end(&mut bytes).await.unwrap();
        socket.write_all(&bytes).await.unwrap();
        socket.shutdown().await.unwrap();
    });
    let started = std::time::Instant::now();
    let tunnel = client
        .open(Address::V4([127, 0, 0, 1]), port, fixture_digest())
        .await
        .unwrap();
    let open = started.elapsed();
    let (mut app, local) = tokio::io::duplex(8192);
    let relay = tokio::spawn(tunnel.relay(local));
    let started = std::time::Instant::now();
    app.write_all(payload).await.unwrap();
    app.shutdown().await.unwrap();
    let mut received = Vec::new();
    app.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, payload);
    relay.await.unwrap().unwrap();
    echo.await.unwrap();
    (open, started.elapsed())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_xhttp_loopback_preserves_grants_and_both_stream_modes() {
    use theia::quic_core::wire::Version;
    timeout(Duration::from_secs(60), async {
        let (remote, server, roots) = native_fixture(true).await;
        for version in [Version::V1, Version::V2] {
            for split in [false, true] {
                let client = H3Client::new(remote, "localhost", &token(), roots.clone())
                    .unwrap()
                    .with_native_lab(version)
                    .unwrap()
                    .with_stream_up(split)
                    .unwrap();
                exact_relay_sample(&client, &vec![0x6a; 96 * 1024]).await;
            }
        }
        let wrong = URL_SAFE_NO_PAD.encode([0x44; 32]);
        let client = H3Client::new(remote, "localhost", &wrong, roots)
            .unwrap()
            .with_native_lab(Version::V2)
            .unwrap();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert!(matches!(
            client
                .open(
                    Address::V4([127, 0, 0, 1]),
                    target.local_addr().unwrap().port(),
                    fixture_digest(),
                )
                .await,
            Err(ClientError::Unauthorized)
        ));
        assert!(timeout(Duration::from_millis(250), target.accept())
            .await
            .is_err());
        server.abort();
    })
    .await
    .unwrap();
}

async fn exercise_pinned_native_endpoint(ip: std::net::IpAddr, external: bool) {
    use theia::quic_core::{scope::NetworkScope, wire::Version};
    let (tls, roots) = native_tls_fixture();
    let local = SocketAddr::new(ip, 0);
    let socket = tokio::net::UdpSocket::bind(local).await.unwrap();
    let remote = socket.local_addr().unwrap();
    // A successful post-drain bind is meaningful only if this exact
    // endpoint was unavailable while its original socket was alive.
    let duplicate = tokio::net::UdpSocket::bind(remote).await.unwrap_err();
    assert!(
        duplicate.kind() == std::io::ErrorKind::AddrInUse
            || (cfg!(target_os = "windows") && duplicate.raw_os_error() == Some(10013)),
        "unexpected duplicate bind: {duplicate}"
    );
    let scope = NetworkScope::pinned([ip; 2], [ip; 2]).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let shutdown = async move {
            let _ = stopped.await;
        };
        if external {
            h3_server::serve_native_external(socket, tls, context(true), shutdown).await
        } else {
            h3_server::serve_native_pinned(socket, scope, tls, context(true), shutdown).await
        }
    });
    for version in [Version::V1, Version::V2] {
        let client = H3Client::new(remote, "localhost", &token(), roots.clone())
            .unwrap()
            .with_native_pinned(version, local, scope)
            .unwrap()
            .with_connection_pool()
            .with_auto_stream_up(Duration::from_secs(60))
            .unwrap();
        let data: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        // Repeated opens exercise the same common connection pool and
        // per-request authorization rather than a new fixture-only relay.
        exact_relay_sample(&client, &data).await;
        exact_relay_sample(&client, b"second pooled request").await;
    }
    let wrong = URL_SAFE_NO_PAD.encode([0x44; 32]);
    let client = H3Client::new(remote, "localhost", &wrong, roots)
        .unwrap()
        .with_native_pinned(Version::V2, local, scope)
        .unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    assert!(matches!(
        client
            .open(
                Address::V4([127, 0, 0, 1]),
                target.local_addr().unwrap().port(),
                fixture_digest(),
            )
            .await,
        Err(ClientError::Unauthorized)
    ));
    assert!(timeout(Duration::from_millis(250), target.accept())
        .await
        .is_err());
    drop(client);
    stop.send(()).unwrap();
    timeout(Duration::from_secs(25), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    // Exercise the real pooled H3 server shutdown contract on both
    // IPv4 and IPv6, not just the laboratory frontend task.
    let rebound = timeout(Duration::from_secs(3), async {
        loop {
            match tokio::net::UdpSocket::bind(remote).await {
                Ok(socket) => break socket,
                Err(error)
                    if error.kind() == std::io::ErrorKind::AddrInUse
                        || (cfg!(target_os = "windows") && error.raw_os_error() == Some(10013)) =>
                {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(error) => panic!("unexpected UDP rebind error: {error}"),
            }
        }
    })
    .await
    .expect("production H3 server retained its endpoint after drain");
    assert_eq!(rebound.local_addr().unwrap(), remote);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pinned_native_h3_ipv4_ipv6_pool_auth_and_drain() {
    timeout(Duration::from_secs(90), async {
        exercise_pinned_native_endpoint("127.0.0.1".parse().unwrap(), false).await;
        exercise_pinned_native_endpoint("::1".parse().unwrap(), true).await;
    })
    .await
    .unwrap();
}

/// Explicitly opt in using a locally assigned, non-loopback interface.
/// This is a same-host smoke test, not a physical-network acceptance result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires an explicitly provisioned network interface"]
async fn pinned_native_h3_non_loopback_interface() {
    let ip: std::net::IpAddr = std::env::var("THEIA_QUIC_TEST_LOCAL")
        .unwrap()
        .parse()
        .unwrap();
    assert!(!ip.is_loopback());
    timeout(
        Duration::from_secs(60),
        exercise_pinned_native_endpoint(ip, false),
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_version_specific_probe_rejects_bad_trust_and_unapproved_endpoint() {
    use theia::{
        camouflage_h3_probe::{probe_quic_h3_native, H3ProbeError},
        camouflage_probe::{ProbeApproval, ProbeRequest},
        quic_core::wire::Version,
    };
    let (remote, server, roots) = native_fixture(true).await;
    let request = ProbeRequest {
        address: remote,
        server_name: "localhost".into(),
        deadline: Duration::from_secs(5),
    };
    let source = remote.ip();
    let approval = ProbeApproval::isolated_loopback_fixture(remote);
    assert!(matches!(
        probe_quic_h3_native(
            request.clone(),
            roots.clone(),
            ProbeApproval::Denied,
            source,
            Version::V2
        )
        .await,
        Err(H3ProbeError::NotApproved)
    ));
    for version in [Version::V1, Version::V2] {
        let report =
            probe_quic_h3_native(request.clone(), roots.clone(), approval, source, version)
                .await
                .unwrap();
        assert_eq!(report.version, version);
        assert_eq!(report.source, source);
        assert_eq!(report.transport.connected_ip, remote.ip());
    }
    let mut wrong = request.clone();
    wrong.server_name = "wrong.invalid".into();
    assert!(matches!(
        probe_quic_h3_native(wrong, roots, approval, source, Version::V2).await,
        Err(H3ProbeError::HandshakeRejected)
    ));
    server.abort();
}

/// Manual matched loopback workload: raw samples, no performance claim.
/// Run in release mode on a quiet machine; independent network/CPU/RSS
/// measurements remain separate acceptance requirements.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual native version loopback benchmark"]
async fn native_xhttp_version_comparison_samples() {
    use theia::quic_core::wire::Version;
    timeout(Duration::from_secs(240), async {
        let (default_addr, default_server, default_roots) = fixture_with_roots(true);
        let (naddr, nserver, nroots) = native_fixture(true).await;
        let payload: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        println!("backend,stream_up,sample,bytes,open_us,relay_us");
        for split in [false, true] {
            for sample in 0..5 {
                for (label, version) in [
                    ("native-default", None),
                    ("native-v1", Some(Version::V1)),
                    ("native-v2", Some(Version::V2)),
                ] {
                    let client = if let Some(version) = version {
                        H3Client::new(naddr, "localhost", &token(), nroots.clone())
                            .unwrap()
                            .with_native_lab(version)
                            .unwrap()
                    } else {
                        H3Client::new(default_addr, "localhost", &token(), default_roots.clone())
                            .unwrap()
                    };
                    let client = client.with_stream_up(split).unwrap();
                    let (open, relay) = exact_relay_sample(&client, &payload).await;
                    println!(
                        "{label},{split},{sample},{},{},{}",
                        payload.len(),
                        open.as_micros(),
                        relay.as_micros()
                    );
                }
            }
        }
        default_server.abort();
        nserver.abort();
    })
    .await
    .unwrap();
}

fn fixture_digest() -> [u8; 32] {
    theia::routing::snapshot::Snapshot::build("theia-example", 1, &[], &[], &[])
        .unwrap()
        .0
        .digest()
}
