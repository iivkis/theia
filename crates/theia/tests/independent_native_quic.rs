//! Independent aioquic 1.2.0 against the native QUIC laboratory, both
//! directions and both versions. Both native OSes check reference-observed
//! PMTUD growth/loss and exact client/listener UDP release. Linux also
//! checks independent ECN codepoint/ACK_ECN evidence. Not an admission test.
#[path = "support/private_pem.rs"]
mod private_pem;

use bytes::{Buf, Bytes};
use rustls_pki_types::PrivatePkcs8KeyDer;
use std::{
    fs,
    future::poll_fn,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command},
    time::{Duration, Instant},
};
use theia::pki::TrustRoots;
use theia::quic_core::{
    h3_adapter::NativeConnection, handshake_udp, listener::Listener, wire::Version,
};
use tokio::net::UdpSocket;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Fixture(Child);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn python() -> Command {
    let mut cmd = Command::new("python");
    cmd.arg(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/e2e/independent_quic_core.py"),
    );
    cmd
}

async fn wait_success(child: &mut Fixture) {
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success(), "independent peer failed");
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn native_client(
    addr: SocketAddr,
    version: Version,
    roots: TrustRoots,
    name: &str,
) -> Result<(theia::quic_core::endpoint::LabSession, SocketAddr), handshake_udp::Error> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let local = socket.local_addr().unwrap();
    handshake_udp::connect(
        socket,
        addr,
        version,
        handshake_udp::Config::client(name, roots)?,
    )
    .await
    .map(|session| (session, local))
}

fn port_busy(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::AddrInUse
        || (cfg!(target_os = "windows") && error.raw_os_error() == Some(10013))
}

async fn assert_endpoint_owned(local: SocketAddr) {
    match UdpSocket::bind(local).await {
        Err(error) if port_busy(&error) => {}
        Err(error) => panic!("unexpected duplicate UDP bind error: {error}"),
        Ok(_) => panic!("duplicate UDP bind succeeded while endpoint was owned"),
    }
}

async fn assert_endpoint_released(local: SocketAddr) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match UdpSocket::bind(local).await {
                Ok(rebound) => {
                    assert_eq!(rebound.local_addr().unwrap(), local);
                    break;
                }
                Err(error) if port_busy(&error) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(error) => panic!("unexpected UDP rebind error: {error}"),
            }
        }
    })
    .await
    .expect("native UDP socket retained after shutdown");
}

async fn native_request(
    (session, local): (theia::quic_core::endpoint::LabSession, SocketAddr),
    paths: &[&str],
) {
    assert_endpoint_owned(local).await;
    let (connection, _) = NativeConnection::start(session).unwrap();
    let (mut driver, mut sender) = h3::client::new(connection).await.unwrap();
    let driver = tokio::spawn(async move {
        let _ = poll_fn(|cx| driver.poll_close(cx)).await;
    });
    // Each next request is opened only after the previous H3 response
    // and FIN. This exercises the same carrier through ECN transitions.
    for &path in paths {
        let mut request = sender
            .send_request(
                http::Request::builder()
                    .method("POST")
                    .uri(path)
                    .body(())
                    .unwrap(),
            )
            .await
            .unwrap();
        request
            .send_data(Bytes::from_static(b"independent request"))
            .await
            .unwrap();
        request.finish().await.unwrap();
        assert_eq!(request.recv_response().await.unwrap().status(), 200);
        let mut body = Vec::new();
        while let Some(mut buf) = request.recv_data().await.unwrap() {
            body.extend_from_slice(&buf.copy_to_bytes(buf.remaining()));
        }
        assert_eq!(body, b"independent response");
    }
    drop(sender);
    driver.abort();
    let _ = driver.await;

    // The native driver, not the H3 frontend, owns the UDP endpoint.
    assert_endpoint_released(local).await;
}

async fn raw_reply(
    session: &mut theia::quic_core::endpoint::LabSession,
    stream: u64,
    expected: &[u8],
) {
    let mut body = Vec::new();
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            while session.flush(Instant::now()).await.unwrap() {}
            let mut chunk = [0; 1024];
            let n = session.read(stream, &mut chunk).unwrap();
            body.extend_from_slice(&chunk[..n]);
            assert!(expected.starts_with(&body));
            if session.finished(stream) && session.pending() == 0 {
                break;
            }
            let wait = session
                .deadline()
                .map(|at| at.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::from_millis(5))
                .min(Duration::from_millis(5));
            session.recv(wait).await.unwrap();
        }
    })
    .await
    .expect("raw independent QUIC reply deadline");
    assert_eq!(body, expected);
}

// Raw stream fixture (not H3): queue complete reliable descriptors before
// flushing so actual UDP coalescing cannot depend on H3 task scheduling.
async fn native_blackhole(
    (mut session, local): (theia::quic_core::endpoint::LabSession, SocketAddr),
) {
    assert_endpoint_owned(local).await;
    let barrier = session.open_bidi().unwrap();
    assert_eq!(barrier, 0);
    session.queue(barrier, b"arm size loss", true).unwrap();
    // The independent peer sends this only after a successful 1326-byte
    // probe and the next larger probe arrives. The larger probe is dropped.
    raw_reply(&mut session, barrier, b"size loss armed").await;

    let stream = session.open_bidi().unwrap();
    assert_eq!(stream, 4);
    for index in 0..9 {
        let size = if index < 6 { 630 } else { 900 };
        let payload = vec![0x21 + index as u8; size];
        session.queue(stream, &payload, index == 8).unwrap();
    }
    raw_reply(&mut session, stream, b"blackhole recovered").await;

    let reuse = session.open_bidi().unwrap();
    assert_eq!(reuse, 8);
    session.queue(reuse, &[0x71; 630], false).unwrap();
    session.queue(reuse, &[0x72; 630], true).unwrap();
    raw_reply(&mut session, reuse, b"base reuse").await;
    session.close(0, Instant::now()).unwrap();
    session.flush(Instant::now()).await.unwrap();
    drop(session);
    assert_endpoint_released(local).await;
}

async fn native_response(session: theia::quic_core::endpoint::LabSession) {
    let (connection, _) = NativeConnection::start(session).unwrap();
    let mut server = h3::server::builder()
        .build::<_, Bytes>(connection)
        .await
        .unwrap();
    let resolver = server.accept().await.unwrap().unwrap();
    let (req, mut stream) = resolver.resolve_request().await.unwrap();
    assert_eq!(req.method(), http::Method::POST);
    assert_eq!(req.uri().path(), "/interop");
    let mut body = Vec::new();
    while let Some(mut buf) = stream.recv_data().await.unwrap() {
        body.extend_from_slice(&buf.copy_to_bytes(buf.remaining()));
    }
    assert_eq!(body, b"independent request");
    stream
        .send_response(http::Response::builder().status(200).body(()).unwrap())
        .await
        .unwrap();
    stream
        .send_data(Bytes::from_static(b"independent response"))
        .await
        .unwrap();
    stream.finish().await.unwrap();
    // Keep the connection alive and continue driving H3 until peer closure.
    drop(stream);
    assert!(
        !matches!(server.accept().await, Ok(Some(_))),
        "unexpected extra request during peer shutdown"
    );
}

fn configs(path: &Path) -> (TrustRoots, TrustRoots, handshake_udp::Config) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    fs::write(path.join("cert.pem"), cert.cert.pem()).unwrap();
    private_pem::write_new_key(&path.join("key.pem"), cert.key_pair.serialize_pem());
    let mut roots = TrustRoots::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let unrelated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut wrong = TrustRoots::empty();
    wrong.add(unrelated.cert.der().clone()).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into();
    let server =
        handshake_udp::Config::server(std::slice::from_ref(cert.cert.der()), &key).unwrap();
    (roots, wrong, server)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires pinned independent aioquic from browser-e2e CI"]
async fn independent_aioquic_v1_v2_bidirectional_h3() {
    let scratch = Scratch(
        std::env::temp_dir().join(format!("theia-quic-core-interop-{}", std::process::id())),
    );
    fs::create_dir(&scratch.0).unwrap();
    tokio::time::timeout(Duration::from_secs(55), async {
        let (trusted, wrong, tls) = configs(&scratch.0);
        let mut command = python();
        command.arg("serve").arg(&scratch.0);
        // Both native OSes have a mandatory DF socket-capability test.
        // The independent peer needs only UDP lengths for PMTUD; ECN
        // ancillary observation remains Linux-only.
        command.arg("pmtud");
        let mut peer = Fixture(command.spawn().unwrap());
        let ports = loop {
            if let Ok(raw) = fs::read_to_string(scratch.0.join("ready")) {
                break raw
                    .lines()
                    .map(|line| line.parse::<u16>().unwrap())
                    .collect::<Vec<_>>();
            }
            assert!(
                peer.0.try_wait().unwrap().is_none(),
                "reference server exited before readiness"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let blackhole_offset = if cfg!(target_os = "linux") { 4 } else { 2 };
        assert_eq!(ports.len(), blackhole_offset + 2);
        let paths = [
            "https://localhost/interop",
            #[cfg(target_os = "linux")]
            "https://localhost/ecn-confirmed",
            #[cfg(target_os = "linux")]
            "https://localhost/ecn-fallback",
        ];
        for (i, version) in [Version::V1, Version::V2].into_iter().enumerate() {
            let addr = SocketAddr::from(([127, 0, 0, 1], ports[i]));
            assert!(native_client(addr, version, wrong.clone(), "localhost")
                .await
                .is_err());
            assert!(
                native_client(addr, version, trusted.clone(), "wrong.example")
                    .await
                    .is_err()
            );
            native_request(
                native_client(addr, version, trusted.clone(), "localhost")
                    .await
                    .unwrap(),
                &paths,
            )
            .await;

            #[cfg(target_os = "linux")]
            native_request(
                native_client(
                    SocketAddr::from(([127, 0, 0, 1], ports[i + 2])),
                    version,
                    trusted.clone(),
                    "localhost",
                )
                .await
                .unwrap(),
                &[
                    "https://localhost/ecn-positive/clean",
                    "https://localhost/ecn-positive/ce",
                    "https://localhost/ecn-positive/invalid",
                    "https://localhost/ecn-positive/fallback",
                    "https://localhost/ecn-positive/reuse",
                ],
            )
            .await;

            native_blackhole(
                native_client(
                    SocketAddr::from(([127, 0, 0, 1], ports[blackhole_offset + i])),
                    version,
                    trusted.clone(),
                    "localhost",
                )
                .await
                .unwrap(),
            )
            .await;

            let mut listener =
                Listener::new(UdpSocket::bind("127.0.0.1:0").await.unwrap(), 4).unwrap();
            let local = listener.local_addr();
            assert_endpoint_owned(local).await;
            let port = local.port();
            let mut client = Fixture(
                python()
                    .arg("client")
                    .arg(&scratch.0)
                    .arg(port.to_string())
                    .arg((i + 1).to_string())
                    .spawn()
                    .unwrap(),
            );
            let session = handshake_udp::accept(listener.accept().await.unwrap(), tls.clone())
                .await
                .unwrap();
            let mut task = tokio::spawn(native_response(session));
            wait_success(&mut client).await;
            // Do not conceal a stuck native driver by unconditionally
            // aborting the server task when the independent peer exits.
            match tokio::time::timeout(Duration::from_secs(3), &mut task).await {
                Ok(result) => result.expect("native response task failed"),
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    panic!("native server did not finish after independent peer close");
                }
            }
            drop(listener);
            assert_endpoint_released(local).await;
        }
        fs::write(scratch.0.join("done"), b"done").unwrap();
        wait_success(&mut peer).await;
    })
    .await
    .expect("independent v1/v2 matrix deadline");
}
