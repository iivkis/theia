//! Native CI dual-transport witness on the same exact IP, name and port.
//! Deliberately does not probe any external or unapproved Internet address.
#[path = "support/quinn_reference.rs"]
mod quinn_reference;

use quinn_reference as quic_transport;
use rcgen::generate_simple_self_signed;
use rustls::{pki_types::PrivatePkcs8KeyDer, RootCertStore};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use theia::{
    camouflage_dual::{probe_dual_h2_h3, DualProbeError, DualProbeTarget},
    camouflage_h3_probe::H3ProbeError,
    camouflage_interfaces::NativeInterfaces,
    camouflage_probe::{ProbeApproval, ProbeError, ProbeRequest},
    camouflage_workflow::{build_preview, DiscoveryPreview, PreviewScope},
};
use tokio::{net::TcpListener, time::timeout};
use tokio_rustls::TlsAcceptor;

struct Loopback {
    address: SocketAddr,
    roots: RootCertStore,
    tcp_task: tokio::task::JoinHandle<()>,
    udp_task: tokio::task::JoinHandle<()>,
}

// Prefer an OS-selected UDP port; if Windows reserves the corresponding
// TCP port, scan a bounded randomized non-ephemeral range. Neither socket
// is released before its peer is acquired. No retry of a failed test.
async fn reserve_pair() -> (TcpListener, std::net::UdpSocket, SocketAddr) {
    use std::io::ErrorKind;
    let conflict = |error: &std::io::Error| {
        error.kind() == ErrorKind::AddrInUse
            || (cfg!(windows) && error.raw_os_error() == Some(10013))
    };
    let mut random = [0; 2];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random).unwrap();
    let offset = usize::from(u16::from_ne_bytes(random));
    for attempt in 0..256 {
        let port = if attempt < 16 {
            0
        } else {
            20000 + ((offset + attempt * 97) % 20000) as u16
        };
        let socket = match std::net::UdpSocket::bind(("127.0.0.1", port)) {
            Ok(socket) => socket,
            Err(error) if conflict(&error) => continue,
            Err(error) => panic!("UDP fixture bind: {error}"),
        };
        let address = socket.local_addr().unwrap();
        let listener = match TcpListener::bind(address).await {
            Ok(listener) => listener,
            Err(error) if conflict(&error) => continue,
            Err(error) => panic!("TCP fixture bind: {error}"),
        };
        socket.set_nonblocking(true).unwrap();
        return (listener, socket, address);
    }
    panic!("no available shared TCP/UDP loopback port after bounded allocation");
}

#[tokio::test]
async fn shared_port_reservations_keep_both_protocols_owned() {
    let mut pairs = Vec::new();
    for _ in 0..8 {
        let pair = reserve_pair().await;
        assert_eq!(pair.0.local_addr().unwrap(), pair.2);
        assert_eq!(pair.1.local_addr().unwrap(), pair.2);
        assert!(!pairs
            .iter()
            .any(|other: &(TcpListener, std::net::UdpSocket, SocketAddr)| other.2 == pair.2));
        pairs.push(pair);
    }
}

async fn fixture(both: bool) -> Loopback {
    let signed = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = signed.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(signed.key_pair.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], key.clone_key().into())
    .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    // Windows can have disjoint dynamic TCP/UDP ranges. Reserve UDP and
    // TCP together before publishing the endpoint, retaining both handles.
    let (listener, socket, address) = reserve_pair().await;
    let (endpoint, socket) = if both {
        let config =
            quic_transport::server_config(vec![cert.clone()], key.clone_key().into()).unwrap();
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(config),
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .expect("QUIC on reserved UDP socket");
        (Some(endpoint), None)
    } else {
        (None, Some(socket))
    };
    let tcp_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _ = acceptor.accept(tcp).await;
    });
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let udp_task = if let Some(endpoint) = endpoint {
        tokio::spawn(async move {
            let incoming = endpoint.accept().await.unwrap();
            let Ok(conn) = quic_transport::accept(incoming).await else {
                return;
            };
            tokio::time::sleep(Duration::from_millis(120)).await;
            drop(conn);
        })
    } else {
        let socket = socket.unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            drop(socket);
        })
    };
    Loopback {
        address,
        roots,
        tcp_task,
        udp_task,
    }
}

fn preview() -> DiscoveryPreview {
    build_preview(
        &NativeInterfaces::default(),
        None,
        PreviewScope::PassiveOnly,
    )
}

fn target(f: &Loopback, approval: ProbeApproval) -> DualProbeTarget {
    DualProbeTarget {
        request: ProbeRequest {
            address: f.address,
            server_name: "localhost".to_owned(),
            deadline: Duration::from_millis(900),
        },
        roots: f.roots.clone(),
        approval,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_pinned_ip_and_sni_verified_on_tcp_h2_and_udp_h3() {
    timeout(Duration::from_secs(8), async {
        let fixture = fixture(true).await;
        let report = probe_dual_h2_h3(
            &preview(),
            target(
                &fixture,
                ProbeApproval::isolated_loopback_fixture(fixture.address),
            ),
        )
        .await
        .unwrap();
        assert!(report.h2.is_ok());
        assert!(report.h3.is_ok());
        assert!(report.both_transports_verified());
        assert!(!report.reality_eligible());
        assert_eq!(report.address, fixture.address);
        fixture.tcp_task.await.unwrap();
        fixture.udp_task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_success_and_udp_h3_failure_must_not_select_candidate() {
    timeout(Duration::from_secs(6), async {
        let fixture = fixture(false).await;
        let report = probe_dual_h2_h3(
            &preview(),
            target(
                &fixture,
                ProbeApproval::isolated_loopback_fixture(fixture.address),
            ),
        )
        .await
        .unwrap();
        assert!(report.h2.is_ok());
        assert!(matches!(
            report.h3,
            Err(H3ProbeError::TimedOut | H3ProbeError::UdpUnavailable)
        ));
        assert!(!report.both_transports_verified());
        assert!(!report.reality_eligible());
        fixture.tcp_task.await.unwrap();
        fixture.udp_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejected_approval_and_trust_fail_before_any_network_connect() {
    let fixture = fixture(true).await;
    let rejected = probe_dual_h2_h3(&preview(), target(&fixture, ProbeApproval::Denied)).await;
    assert!(matches!(rejected, Err(DualProbeError::NotApproved)));
    let mut no_roots = target(
        &fixture,
        ProbeApproval::isolated_loopback_fixture(fixture.address),
    );
    no_roots.roots = RootCertStore::empty();
    assert!(matches!(
        probe_dual_h2_h3(&preview(), no_roots).await,
        Err(DualProbeError::NoTrustAnchors)
    ));
    let mut bad_name = target(
        &fixture,
        ProbeApproval::isolated_loopback_fixture(fixture.address),
    );
    bad_name.request.server_name = "127.0.0.1".to_owned();
    assert!(matches!(
        probe_dual_h2_h3(&preview(), bad_name).await,
        Err(DualProbeError::InvalidServerName)
    ));
    fixture.tcp_task.abort();
    fixture.udp_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_ca_and_sni_never_produce_h2_or_h3_verified_pair() {
    timeout(Duration::from_secs(8), async {
        let fixture = fixture(true).await;
        let mut wrong = target(
            &fixture,
            ProbeApproval::isolated_loopback_fixture(fixture.address),
        );
        let other = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(other.cert.der().clone()).unwrap();
        wrong.roots = roots;
        let report = probe_dual_h2_h3(&preview(), wrong).await.unwrap();
        assert!(matches!(report.h2, Err(ProbeError::TlsRejected)));
        assert!(matches!(report.h3, Err(H3ProbeError::HandshakeRejected)));
        assert!(!report.both_transports_verified());
        fixture.tcp_task.await.unwrap();
        fixture.udp_task.await.unwrap();
    })
    .await
    .unwrap();
}
