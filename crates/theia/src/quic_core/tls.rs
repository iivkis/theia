//! TLS 1.3 factories using the existing rustls QUIC API.
//! No packet I/O, application admission, transport parameter validation or
//! address validation is performed by these factories.
use super::wire::Version;
use rustls::{pki_types::ServerName, quic, ClientConfig, Error, ServerConfig};
use std::sync::Arc;

fn version(value: Version) -> quic::Version {
    match value {
        Version::V1 => quic::Version::V1,
        Version::V2 => quic::Version::V2,
    }
}

pub fn client(
    config: Arc<ClientConfig>,
    wire_version: Version,
    name: ServerName<'static>,
    params: Vec<u8>,
) -> Result<quic::Connection, Error> {
    if config.enable_early_data {
        return Err(Error::General("Theia QUIC forbids 0-RTT".into()));
    }
    // Independent peers may send post-handshake tickets. Parse them
    // through rustls but never retain tickets or resume a later connection.
    let mut config = (*config).clone();
    config.resumption = rustls::client::Resumption::disabled();
    quic::ClientConnection::new(Arc::new(config), version(wire_version), name, params)
        .map(quic::Connection::Client)
}

pub fn server(
    config: Arc<ServerConfig>,
    wire_version: Version,
    params: Vec<u8>,
) -> Result<quic::Connection, Error> {
    if config.max_early_data_size != 0 {
        return Err(Error::General("Theia QUIC forbids 0-RTT".into()));
    }
    quic::ServerConnection::new(config, version(wire_version), params).map(quic::Connection::Server)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{pki_types::PrivatePkcs8KeyDer, RootCertStore};

    fn configs() -> (ClientConfig, ServerConfig) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der.clone()], key)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(der).unwrap();
        let mut client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        server.alpn_protocols = vec![b"h3".to_vec()];
        client.alpn_protocols = vec![b"h3".to_vec()];
        (client, server)
    }

    // In-memory TLS handshake only. No encrypted QUIC packet is exchanged.
    fn transfer(source: &mut quic::Connection, dest: &mut quic::Connection) -> Result<bool, Error> {
        let mut changed = false;
        for _ in 0..8 {
            let mut bytes = Vec::new();
            let keys = source.write_hs(&mut bytes);
            if !bytes.is_empty() {
                dest.read_hs(&bytes)?;
                changed = true;
            }
            if keys.is_none() && bytes.is_empty() {
                break;
            }
        }
        Ok(changed)
    }

    #[test]
    fn tls13_v1_v2_and_hostname_verification() {
        for v in [Version::V1, Version::V2] {
            let (cc, sc) = configs();
            let mut c = client(
                Arc::new(cc),
                v,
                ServerName::try_from("localhost").unwrap(),
                vec![1, 1, 1],
            )
            .unwrap();
            let mut s = server(Arc::new(sc), v, vec![1, 1, 2]).unwrap();
            for _ in 0..16 {
                let outgoing = transfer(&mut c, &mut s).unwrap();
                let incoming = transfer(&mut s, &mut c).unwrap();
                if !outgoing && !incoming {
                    break;
                }
            }
            assert!(!c.is_handshaking());
            assert!(!s.is_handshaking());
            assert_eq!(c.alpn_protocol(), Some(b"h3".as_slice()));
            assert_eq!(s.alpn_protocol(), Some(b"h3".as_slice()));
            assert_eq!(c.quic_transport_parameters(), Some([1, 1, 2].as_slice()));
            assert_eq!(s.quic_transport_parameters(), Some([1, 1, 1].as_slice()));
            assert_eq!(
                c.export_keying_material([0; 32], b"test", None).unwrap(),
                s.export_keying_material([0; 32], b"test", None).unwrap(),
            );

            let (cc, sc) = configs();
            let mut c = client(
                Arc::new(cc),
                v,
                ServerName::try_from("wrong.invalid").unwrap(),
                vec![],
            )
            .unwrap();
            let mut s = server(Arc::new(sc), v, vec![]).unwrap();
            transfer(&mut c, &mut s).unwrap();
            assert!(transfer(&mut s, &mut c).is_err());
        }
    }

    #[test]
    fn rejects_early_data_configuration() {
        let (mut cc, mut sc) = configs();
        cc.enable_early_data = true;
        sc.max_early_data_size = u32::MAX;
        assert!(client(
            Arc::new(cc),
            Version::V1,
            ServerName::try_from("localhost").unwrap(),
            vec![]
        )
        .is_err());
        assert!(server(Arc::new(sc), Version::V2, vec![]).is_err());
    }
    #[test]
    fn crypto_driver_reassembles_and_separates_tls_levels() {
        use crate::quic_core::handshake::{Driver, Level};
        for v in [Version::V1, Version::V2] {
            let (cc, sc) = configs();
            let mut c = Driver::new(
                client(
                    Arc::new(cc),
                    v,
                    ServerName::try_from("localhost").unwrap(),
                    vec![1, 1, 1],
                )
                .unwrap(),
            );
            let mut s = Driver::new(server(Arc::new(sc), v, vec![1, 1, 2]).unwrap());
            let first = c.poll_output().unwrap().unwrap();
            assert_eq!(first.level, Level::Initial);
            let split = first.data.len() / 2;
            s.receive(first.level, split as u64, &first.data[split..])
                .unwrap();
            assert!(s.poll_output().unwrap().is_none());
            s.receive(first.level, 0, &first.data[..split]).unwrap();
            // Synchronize each side's key transitions before passing the
            // next level's data, as a real packet engine must do.
            for _ in 0..16 {
                while let Some(f) = s.poll_output().unwrap() {
                    if !f.data.is_empty() {
                        c.receive(f.level, f.offset, &f.data).unwrap();
                    }
                    if f.keys.is_some() {
                        while let Some(reply) = c.poll_output().unwrap() {
                            if !reply.data.is_empty() {
                                s.receive(reply.level, reply.offset, &reply.data).unwrap();
                            }
                        }
                    }
                }
                while let Some(f) = c.poll_output().unwrap() {
                    if !f.data.is_empty() {
                        s.receive(f.level, f.offset, &f.data).unwrap();
                    }
                }
                if c.tls_complete() && s.tls_complete() {
                    break;
                }
            }
            assert!(c.tls_complete() && s.tls_complete());
            assert_eq!(c.negotiated_alpn(), Some(b"h3".as_slice()));
            assert_eq!(c.peer_parameters(), Some([1, 1, 2].as_slice()));
        }
    }

    #[tokio::test]
    async fn tls_application_keys_protect_bidirectional_loopback_streams() {
        use crate::quic_core::endpoint::LabSession;
        use rustls::quic::{KeyChange, Keys};
        use std::time::{Duration, Instant};
        use tokio::net::UdpSocket;

        fn move_hs(
            source: &mut quic::Connection,
            target: &mut quic::Connection,
            application: &mut Option<Keys>,
        ) -> bool {
            let mut activity = false;
            for _ in 0..8 {
                let mut bytes = Vec::new();
                let change = source.write_hs(&mut bytes);
                let changed = change.is_some();
                if let Some(KeyChange::OneRtt { keys, .. }) = change {
                    *application = Some(keys);
                }
                if !bytes.is_empty() {
                    target.read_hs(&bytes).unwrap();
                    activity = true;
                }
                if !changed && bytes.is_empty() {
                    break;
                }
            }
            activity
        }

        for version in [Version::V1, Version::V2] {
            let (cc, sc) = configs();
            let mut c = client(
                Arc::new(cc),
                version,
                ServerName::try_from("localhost").unwrap(),
                vec![1, 1, 1],
            )
            .unwrap();
            let mut s = server(Arc::new(sc), version, vec![1, 1, 2]).unwrap();
            let mut ck = None;
            let mut sk = None;
            for _ in 0..16 {
                let a = move_hs(&mut c, &mut s, &mut ck);
                let b = move_hs(&mut s, &mut c, &mut sk);
                if !a && !b {
                    break;
                }
            }
            assert!(!c.is_handshaking() && !s.is_handshaking());
            let ca = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sa = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let caddr = ca.local_addr().unwrap();
            let saddr = sa.local_addr().unwrap();
            let mut c = LabSession::connect(ca, saddr, false, [1; 8], [2; 8], ck.unwrap())
                .await
                .unwrap();
            let mut s = LabSession::connect(sa, caddr, true, [2; 8], [1; 8], sk.unwrap())
                .await
                .unwrap();
            let ci = c.open_uni().unwrap();
            let si = s.open_uni().unwrap();
            c.queue(ci, b"client stream", true).unwrap();
            s.queue(si, b"server stream", true).unwrap();
            let wait = Duration::from_secs(1);
            assert!(c.flush(Instant::now()).await.unwrap());
            assert!(s.recv(wait).await.unwrap());
            let mut data = [0; 13];
            assert_eq!(s.read(ci, &mut data).unwrap(), 13);
            assert_eq!(&data, b"client stream");
            assert!(s.finished(ci));
            assert!(s.flush(Instant::now()).await.unwrap()); // ACK first
            assert!(c.recv(wait).await.unwrap());
            assert_eq!(c.pending(), 0);
            assert!(s.flush(Instant::now()).await.unwrap());
            assert!(c.recv(wait).await.unwrap());
            assert_eq!(c.read(si, &mut data).unwrap(), 13);
            assert_eq!(&data, b"server stream");
            assert!(c.finished(si));
            assert!(c.flush(Instant::now()).await.unwrap());
            assert!(s.recv(wait).await.unwrap());
            assert_eq!(s.pending(), 0);
        }
    }

    // Exercise the new production TLS factory through the real native UDP
    // endpoint, including mixed-provider interoperability and key updates.
    #[cfg(feature = "server-runtime")]
    #[tokio::test]
    async fn boringssl_native_udp_interoperates_and_rotates_v1_v2() {
        use crate::quic_core::handshake_udp::{establish, Config};
        use crate::{h2_btls, own_tls::Trust, transport_policy::Carrier};
        use std::time::{Duration, Instant};
        use tokio::net::UdpSocket;

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().clone();
        let key: rustls::pki_types::PrivateKeyDer<'static> =
            PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into();
        let mut roots = RootCertStore::empty();
        roots.add(der.clone()).unwrap();

        let bc = Arc::new(h2_btls::Client::for_carrier("localhost", &Trust::Roots(roots.clone().into()), Carrier::H3).unwrap());
        let bs = Arc::new(h2_btls::Server::for_carrier(std::slice::from_ref(&der), &key, Carrier::H3).unwrap());
        let mut reference_server = Carrier::H3.server_tls(vec![der], key).unwrap();
        reference_server.send_tls13_tickets = 0;
        let reference_client = Arc::new(Carrier::H3.client_tls(roots).unwrap());
        let reference_server = Arc::new(reference_server);

        for version in [Version::V1, Version::V2] {
            for (boring_client, boring_server) in [(true, true), (true, false), (false, true)] {
                let cc = if boring_client {
                    let factory = Arc::clone(&bc);
                    Config::Boring { server: false, factory: Arc::new(move || factory.ssl().map_err(|_| ())) }
                } else {
                    Config::Client { tls: reference_client.clone(), name: ServerName::try_from("localhost").unwrap() }
                };
                let sc = if boring_server {
                    let factory = Arc::clone(&bs);
                    Config::Boring { server: true, factory: Arc::new(move || factory.ssl().map_err(|_| ())) }
                } else {
                    Config::Server(reference_server.clone())
                };
                let ca = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let sa = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let caddr = ca.local_addr().unwrap();
                let saddr = sa.local_addr().unwrap();
                let (client, server) = tokio::join!(
                    establish(ca, saddr, version, [1; 8], [2; 8], cc),
                    establish(sa, caddr, version, [2; 8], [1; 8], sc),
                );
                let mut client = client.unwrap();
                let mut server = server.unwrap();
                async fn pump(
                    from: &mut crate::quic_core::endpoint::LabSession,
                    to: &mut crate::quic_core::endpoint::LabSession,
                ) {
                    for _ in 0..50 {
                        if from.flush(Instant::now()).await.unwrap() {
                            for _ in 0..8 {
                                if to.recv(Duration::from_millis(100)).await.unwrap() {
                                    return;
                                }
                            }
                            panic!("no protected application packet received");
                        }
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                    panic!("scheduler did not send");
                }
                pump(&mut server, &mut client).await;
                assert!(client.handshake_confirmed());
                pump(&mut client, &mut server).await;
                let id = client.open_bidi().unwrap();
                client.queue(id, b"before", false).unwrap();
                pump(&mut client, &mut server).await;
                let mut data = [0; 6];
                assert_eq!(server.read(id, &mut data).unwrap(), 6);
                assert_eq!(&data, b"before");
                pump(&mut server, &mut client).await;
                client.update_keys().unwrap();
                client.queue(id, b"after", true).unwrap();
                pump(&mut client, &mut server).await;
                assert_eq!(server.read(id, &mut data).unwrap(), 5);
                assert_eq!(&data[..5], b"after");
                assert!(server.finished(id));
                pump(&mut server, &mut client).await;
                server.queue(id, b"reply", true).unwrap();
                pump(&mut server, &mut client).await;
                assert_eq!(client.read(id, &mut data).unwrap(), 5);
                assert_eq!(&data[..5], b"reply");
            }
        }
    }

    #[tokio::test]
    async fn actual_udp_handshake_and_stream_v1_v2() {
        use crate::quic_core::handshake_udp::{establish, Config};
        use std::time::{Duration, Instant};
        use tokio::net::UdpSocket;

        for version in [Version::V1, Version::V2] {
            let (cc, mut sc) = configs();
            sc.send_tls13_tickets = 0;
            let ca = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sa = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let caddr = ca.local_addr().unwrap();
            let saddr = sa.local_addr().unwrap();
            let (c, s) = tokio::join!(
                establish(
                    ca,
                    saddr,
                    version,
                    [1; 8],
                    [2; 8],
                    Config::Client {
                        tls: Arc::new(cc),
                        name: ServerName::try_from("localhost").unwrap(),
                    }
                ),
                establish(
                    sa,
                    caddr,
                    version,
                    [2; 8],
                    [1; 8],
                    Config::Server(Arc::new(sc))
                ),
            );
            let mut c = c.unwrap();
            let mut s = s.unwrap();
            assert!(s.handshake_confirmed());
            assert!(!c.handshake_confirmed());
            assert!(c.update_keys().is_err());
            async fn pump(
                from: &mut crate::quic_core::endpoint::LabSession,
                to: &mut crate::quic_core::endpoint::LabSession,
            ) {
                for _ in 0..50 {
                    if from.flush(Instant::now()).await.unwrap() {
                        // Allow for stale handshake packets before the next 1-RTT.
                        for _ in 0..8 {
                            if to.recv(Duration::from_millis(100)).await.unwrap() {
                                return;
                            }
                        }
                        panic!("no protected application packet received");
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                panic!("scheduler did not send");
            }
            pump(&mut s, &mut c).await;
            assert!(c.handshake_confirmed());
            pump(&mut c, &mut s).await;
            let stream = c.open_bidi().unwrap();
            c.queue(stream, b"udp handshake", true).unwrap();
            pump(&mut c, &mut s).await;
            let mut out = [0; 13];
            assert_eq!(s.read(stream, &mut out).unwrap(), 13);
            assert_eq!(&out, b"udp handshake");
            assert!(s.finished(stream));
            pump(&mut s, &mut c).await;
            c.update_keys().unwrap();
            let second = c.open_uni().unwrap();
            c.queue(second, b"new key", true).unwrap();
            pump(&mut c, &mut s).await;
            assert_eq!(s.read(second, &mut out).unwrap(), 7);
            assert_eq!(&out[..7], b"new key");
            pump(&mut s, &mut c).await;
            s.queue(stream, b"response", true).unwrap();
            pump(&mut s, &mut c).await;
            assert_eq!(c.read(stream, &mut out).unwrap(), 8);
            assert_eq!(&out[..8], b"response");
            pump(&mut c, &mut s).await;
            let ongoing = c.open_bidi().unwrap();
            c.queue(ongoing, b"before", false).unwrap();
            pump(&mut c, &mut s).await;
            assert_eq!(s.read(ongoing, &mut out).unwrap(), 6);
            assert_eq!(&out[..6], b"before");
            pump(&mut s, &mut c).await;

            let moved = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let moved_addr = moved.local_addr().unwrap();
            c.rebind(moved, Instant::now()).await.unwrap();
            let wait = Duration::from_secs(1);
            // The first authenticated packet only initiates validation.
            assert!(!s.recv(wait).await.unwrap());
            assert_eq!(s.peer_addr(), caddr);
            assert!(c.recv(wait).await.unwrap()); // challenge, sends response
            assert!(s.recv(wait).await.unwrap()); // authenticated response
            assert_eq!(s.peer_addr(), moved_addr);
            pump(&mut s, &mut c).await; // ACK the response
            pump(&mut c, &mut s).await; // ACK the challenge
            c.queue(ongoing, b"after", true).unwrap();
            pump(&mut c, &mut s).await;
            assert_eq!(s.read(ongoing, &mut out).unwrap(), 5);
            assert_eq!(&out[..5], b"after");
            assert!(s.finished(ongoing));
            pump(&mut s, &mut c).await;
            s.queue(ongoing, b"still open", true).unwrap();
            pump(&mut s, &mut c).await;
            assert_eq!(c.read(ongoing, &mut out).unwrap(), 10);
            assert_eq!(&out[..10], b"still open");
            use crate::quic_core::lifecycle::ShutdownPhase;
            c.close(42, Instant::now()).unwrap();
            assert!(c.open_uni().is_err());
            pump(&mut c, &mut s).await;
            assert_eq!(c.shutdown_phase(), ShutdownPhase::Closing);
            assert_eq!(s.shutdown_phase(), ShutdownPhase::Draining);
            assert!(s.open_bidi().is_err());
            assert!(!s.flush(Instant::now()).await.unwrap());
            let deadline = s.deadline().unwrap();
            assert!(!s.flush(deadline).await.unwrap());
            assert_eq!(s.shutdown_phase(), ShutdownPhase::Closed);
        }
    }

    #[tokio::test]
    async fn shared_listener_retry_two_connections_v1_v2() {
        use crate::quic_core::{handshake_udp, listener::Listener};
        use std::time::{Duration, Instant};
        use tokio::net::UdpSocket;
        let (cc, mut sc) = configs();
        sc.send_tls13_tickets = 0;
        let cc = Arc::new(cc);
        let sc = Arc::new(sc);
        let mut listener = Listener::new(UdpSocket::bind("127.0.0.1:0").await.unwrap(), 4).unwrap();
        let addr = listener.local_addr();
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        let (a, b, servers) = tokio::time::timeout(Duration::from_secs(12), async {
            tokio::join!(
                handshake_udp::connect(
                    a,
                    addr,
                    Version::V1,
                    cc.clone(),
                    ServerName::try_from("localhost").unwrap()
                ),
                handshake_udp::connect(
                    b,
                    addr,
                    Version::V2,
                    cc.clone(),
                    ServerName::try_from("localhost").unwrap()
                ),
                async {
                    let x = listener.accept().await.unwrap();
                    let y = listener.accept().await.unwrap();
                    tokio::join!(
                        handshake_udp::accept(x, sc.clone()),
                        handshake_udp::accept(y, sc.clone())
                    )
                },
            )
        })
        .await
        .unwrap();
        let (mut a, mut b) = (a.unwrap(), b.unwrap());
        let (mut x, mut y) = (servers.0.unwrap(), servers.1.unwrap());
        if x.peer_addr() != a_addr {
            std::mem::swap(&mut x, &mut y);
        }
        assert_eq!(x.peer_addr(), a_addr);
        assert_eq!(y.peer_addr(), b_addr);
        assert!(x.handshake_confirmed() && y.handshake_confirmed());
        for (c, s, expected) in [
            (&mut a, &mut x, b"alpha".as_slice()),
            (&mut b, &mut y, b"bravo".as_slice()),
        ] {
            // TLS completion is no longer conditional on the final Handshake
            // ACK. Drive HANDSHAKE_DONE before asserting application delivery.
            for _ in 0..20 {
                s.flush(Instant::now()).await.unwrap();
                c.recv(Duration::from_millis(50)).await.unwrap();
                if c.handshake_confirmed() {
                    break;
                }
            }
            assert!(c.handshake_confirmed());
            let id = c.open_uni().unwrap();
            assert_eq!(id, 2);
            c.queue(id, expected, true).unwrap();
            let mut out = [0; 5];
            let mut read = 0;
            for _ in 0..40 {
                c.flush(Instant::now()).await.unwrap();
                if s.recv(Duration::from_millis(50)).await.unwrap() {
                    if let Ok(n) = s.read(id, &mut out[read..]) {
                        read += n;
                    }
                    if read == out.len() {
                        break;
                    }
                }
            }
            assert_eq!(read, 5);
            assert_eq!(out.as_slice(), expected);
        }
    }

    #[tokio::test]
    async fn routed_cid_rotation_migration_and_stateless_reset_v1_v2() {
        use crate::quic_core::{
            endpoint::LabSession, handshake_udp, lifecycle::ShutdownPhase, listener::Listener,
        };
        use std::time::{Duration, Instant};
        use tokio::net::UdpSocket;

        async fn pump(from: &mut LabSession, to: &mut LabSession) {
            for _ in 0..100 {
                if from.flush(Instant::now()).await.unwrap() {
                    for _ in 0..8 {
                        if to.recv(Duration::from_millis(100)).await.unwrap() {
                            return;
                        }
                    }
                    panic!("expected authenticated packet");
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            panic!("no scheduled packet");
        }

        for version in [Version::V1, Version::V2] {
            let (cc, mut sc) = configs();
            sc.send_tls13_tickets = 0;
            let mut listener =
                Listener::new(UdpSocket::bind("127.0.0.1:0").await.unwrap(), 8).unwrap();
            let addr = listener.local_addr();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let old = socket.local_addr().unwrap();
            let (c, s) = tokio::join!(
                handshake_udp::connect(
                    socket,
                    addr,
                    version,
                    Arc::new(cc),
                    ServerName::try_from("localhost").unwrap()
                ),
                async {
                    handshake_udp::accept(listener.accept().await.unwrap(), Arc::new(sc)).await
                },
            );
            let (mut c, mut s) = (c.unwrap(), s.unwrap());
            pump(&mut s, &mut c).await; // HANDSHAKE_DONE
            pump(&mut c, &mut s).await;
            assert_eq!(s.advertise_connection_id().await.unwrap(), 1);
            pump(&mut s, &mut c).await;
            pump(&mut c, &mut s).await;
            let stream = c.open_bidi().unwrap();
            c.queue(stream, b"before", false).unwrap();
            pump(&mut c, &mut s).await;
            let mut out = [0; 16];
            assert_eq!(s.read(stream, &mut out).unwrap(), 6);
            assert_eq!(&out[..6], b"before");
            pump(&mut s, &mut c).await;

            // Linux's 127/8 permits an actual change of source IP in this
            // closed fixture. Windows covers the same CID rotation with a
            // new UDP port without assuming another loopback IP is assigned.
            let bind = if cfg!(target_os = "linux") {
                "127.0.0.2:0"
            } else {
                "127.0.0.1:0"
            };
            let moved = UdpSocket::bind(bind).await.unwrap();
            let next = moved.local_addr().unwrap();
            c.rebind(moved, Instant::now()).await.unwrap();
            let wait = Duration::from_secs(1);
            assert!(!s.recv(wait).await.unwrap());
            assert_eq!(s.peer_addr(), old);
            assert!(c.recv(wait).await.unwrap());
            assert!(s.recv(wait).await.unwrap());
            assert_eq!(s.peer_addr(), next);
            pump(&mut s, &mut c).await;
            pump(&mut c, &mut s).await; // ACK the challenge
            pump(&mut c, &mut s).await; // retire sequence zero
            pump(&mut s, &mut c).await;
            // Retirement released the active-ID slot, not the Retry replay tombstone.
            assert_eq!(s.advertise_connection_id().await.unwrap(), 2);
            pump(&mut s, &mut c).await;
            pump(&mut c, &mut s).await;
            c.queue(stream, b"after", false).unwrap();
            pump(&mut c, &mut s).await;
            assert_eq!(s.read(stream, &mut out).unwrap(), 5);
            assert_eq!(&out[..5], b"after");
            pump(&mut s, &mut c).await;
            s.queue(stream, b"reply", true).unwrap();
            pump(&mut s, &mut c).await;
            assert_eq!(c.read(stream, &mut out).unwrap(), 5);
            assert_eq!(&out[..5], b"reply");
            pump(&mut c, &mut s).await;

            // Simulate loss of the server connection object while the
            // endpoint still owns its reset key and bounded CID tombstones.
            drop(s);
            tokio::time::sleep(Duration::from_millis(250)).await;
            c.queue(stream, b"gone", true).unwrap();
            tokio::time::timeout(Duration::from_secs(3), async {
                while c.shutdown_phase() != ShutdownPhase::Draining {
                    c.flush(Instant::now()).await.unwrap();
                    c.recv(Duration::from_millis(20)).await.unwrap();
                }
            })
            .await
            .unwrap();
            assert!(!c.flush(Instant::now()).await.unwrap());
            assert!(c.open_bidi().is_err());
        }
    }

    #[tokio::test]
    async fn version_negotiation_restarts_with_fresh_connection_and_authenticated_choice() {
        use crate::quic_core::{handshake_udp, listener::Listener, negotiation::VersionPolicy};
        use tokio::net::UdpSocket;
        let (cc, mut sc) = configs();
        sc.send_tls13_tickets = 0;
        let mut listener = Listener::with_versions(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            2,
            VersionPolicy::exact(Version::V1),
        )
        .unwrap();
        let addr = listener.local_addr();
        let (client, server) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            tokio::join!(
                handshake_udp::connect_versions(
                    "127.0.0.1:0".parse().unwrap(),
                    addr,
                    VersionPolicy::new(&[Version::V2, Version::V1]).unwrap(),
                    Arc::new(cc),
                    ServerName::try_from("localhost").unwrap()
                ),
                async {
                    handshake_udp::accept(listener.accept().await.unwrap(), Arc::new(sc)).await
                }
            )
        })
        .await
        .unwrap();
        let (version, mut client) = client.unwrap();
        let mut server = server.unwrap();
        assert_eq!(version, Version::V1);
        assert_eq!(
            &client.take_channel_binding().unwrap()[..],
            &server.take_channel_binding().unwrap()[..]
        );
    }

    #[tokio::test]
    async fn native_h3_request_response_and_exporter_v1_v2() {
        use crate::quic_core::{h3_adapter::NativeConnection, handshake_udp, listener::Listener};
        use bytes::{Buf, Bytes};
        use std::{future::poll_fn, time::Duration};
        use tokio::net::UdpSocket;
        for version in [Version::V1, Version::V2] {
            let (cc, mut sc) = configs();
            sc.send_tls13_tickets = 0;
            let mut listener =
                Listener::new(UdpSocket::bind("127.0.0.1:0").await.unwrap(), 2).unwrap();
            let addr = listener.local_addr();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            tokio::time::timeout(Duration::from_secs(15), async {
                let (client, server) = tokio::join!(
                    handshake_udp::connect(
                        socket,
                        addr,
                        version,
                        Arc::new(cc),
                        ServerName::try_from("localhost").unwrap()
                    ),
                    async {
                        handshake_udp::accept(listener.accept().await.unwrap(), Arc::new(sc)).await
                    },
                );
                let (client, ck) = NativeConnection::start(client.unwrap()).unwrap();
                let (server, sk) = NativeConnection::start(server.unwrap()).unwrap();
                assert_eq!(&ck[..], &sk[..]);
                let (client, server) = tokio::join!(h3::client::new(client), async {
                    h3::server::builder().build::<_, Bytes>(server).await
                },);
                let (mut driver, mut sender) = client.unwrap();
                let mut server = server.unwrap();
                let driver = tokio::spawn(async move {
                    let _ = poll_fn(|cx| driver.poll_close(cx)).await;
                });
                let ((), ()) = tokio::join!(
                    async {
                        let mut request = sender
                            .send_request(
                                http::Request::builder()
                                    .uri("https://localhost/native")
                                    .body(())
                                    .unwrap(),
                            )
                            .await
                            .unwrap();
                        request
                            .send_data(Bytes::from_static(b"native request"))
                            .await
                            .unwrap();
                        request.finish().await.unwrap();
                        assert_eq!(request.recv_response().await.unwrap().status(), 200);
                        let mut data = Vec::new();
                        while let Some(mut buf) = request.recv_data().await.unwrap() {
                            data.extend_from_slice(&buf.copy_to_bytes(buf.remaining()));
                        }
                        assert_eq!(data, b"native response");
                    },
                    async {
                        let resolver = server.accept().await.unwrap().unwrap();
                        let (req, mut stream) = resolver.resolve_request().await.unwrap();
                        assert_eq!(req.uri().path(), "/native");
                        let mut data = Vec::new();
                        while let Some(mut buf) = stream.recv_data().await.unwrap() {
                            data.extend_from_slice(&buf.copy_to_bytes(buf.remaining()));
                        }
                        assert_eq!(data, b"native request");
                        stream
                            .send_response(http::Response::builder().status(200).body(()).unwrap())
                            .await
                            .unwrap();
                        stream
                            .send_data(Bytes::from_static(b"native response"))
                            .await
                            .unwrap();
                        stream.finish().await.unwrap();
                    }
                );
                driver.abort();
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn native_h3_reuses_connection_beyond_initial_stream_credit() {
        use crate::quic_core::{h3_adapter::NativeConnection, handshake_udp, listener::Listener};
        use bytes::Bytes;
        use std::{future::poll_fn, time::Duration};
        use tokio::net::UdpSocket;
        let (cc, mut sc) = configs();
        sc.send_tls13_tickets = 0;
        let mut listener = Listener::new(UdpSocket::bind("127.0.0.1:0").await.unwrap(), 2).unwrap();
        let addr = listener.local_addr();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        tokio::time::timeout(Duration::from_secs(30), async {
            let (client, server) = tokio::join!(
                handshake_udp::connect(
                    socket,
                    addr,
                    Version::V2,
                    Arc::new(cc),
                    ServerName::try_from("localhost").unwrap()
                ),
                async {
                    handshake_udp::accept(listener.accept().await.unwrap(), Arc::new(sc)).await
                }
            );
            let (client, _) = NativeConnection::start(client.unwrap()).unwrap();
            let (server, _) = NativeConnection::start(server.unwrap()).unwrap();
            let (client, server) = tokio::join!(h3::client::new(client), async {
                h3::server::builder().build::<_, Bytes>(server).await
            });
            let (mut driver, mut sender) = client.unwrap();
            let mut server = server.unwrap();
            let driver = tokio::spawn(async move {
                let _ = poll_fn(|cx| driver.poll_close(cx)).await;
            });
            tokio::join!(
                async {
                    for n in 0..96 {
                        let mut stream = sender
                            .send_request(
                                http::Request::builder()
                                    .uri(format!("https://localhost/{n}"))
                                    .body(())
                                    .unwrap(),
                            )
                            .await
                            .unwrap();
                        stream.finish().await.unwrap();
                        assert_eq!(stream.recv_response().await.unwrap().status(), 204);
                        assert!(stream.recv_data().await.unwrap().is_none());
                    }
                },
                async {
                    for n in 0..96 {
                        let resolver = server.accept().await.unwrap().unwrap();
                        let (req, mut stream) = resolver.resolve_request().await.unwrap();
                        assert_eq!(req.uri().path(), format!("/{n}"));
                        assert!(stream.recv_data().await.unwrap().is_none());
                        stream
                            .send_response(http::Response::builder().status(204).body(()).unwrap())
                            .await
                            .unwrap();
                        stream.finish().await.unwrap();
                    }
                }
            );
            driver.abort();
        })
        .await
        .unwrap();
    }

    #[test]
    fn bidi_and_replenishment_respects_direction_and_consumption() {
        use crate::quic_core::{flow::ReceiveFlow, send_flow::SendFlow};
        let mut send = SendFlow::new(false, 1, 4, 4).unwrap();
        send.enable_bidi(1, 1).unwrap();
        let id = send.open_bidi().unwrap();
        assert_eq!(id, 0);
        let mut receive = ReceiveFlow::new(true, 1, 1, 4, 4, 4).unwrap();
        receive.enable_local_bidi(1).unwrap();
        assert!(receive.insert(1, 0, b"x", false).is_err());
        receive.insert(id, 0, b"abcd", false).unwrap();
        let mut bytes = [0; 2];
        assert_eq!(receive.read_replenish(id, &mut bytes), Ok((2, 6, 6)));
        assert_eq!(&bytes, b"ab");
        receive.insert(id, 4, b"ef", true).unwrap();
        assert_eq!(receive.used(), 6);
        receive.register_local_bidi(1).unwrap();
        assert!(receive.insert(3, 0, b"x", false).is_err());
        send.register_peer_bidi(1).unwrap();
        assert!(send.register_peer_bidi(3).is_err());
        assert!(send.encode(1, b"ok", true).is_ok());
    }

    #[test]
    fn application_key_update_retains_packet_numbers_and_reordered_old_keys() {
        use crate::quic_core::{
            key_update::{Receiver, Sender},
            packet::Error,
        };
        use rustls::quic::{KeyChange, Keys, Secrets};
        use std::time::{Duration, Instant};

        fn move_hs(
            source: &mut quic::Connection,
            target: &mut quic::Connection,
            application: &mut Option<(Keys, Secrets)>,
        ) -> bool {
            let mut activity = false;
            for _ in 0..8 {
                let mut bytes = Vec::new();
                let change = source.write_hs(&mut bytes);
                let changed = change.is_some();
                if let Some(KeyChange::OneRtt { keys, next }) = change {
                    *application = Some((keys, next));
                }
                if !bytes.is_empty() {
                    target.read_hs(&bytes).unwrap();
                    activity = true;
                }
                if !changed && bytes.is_empty() {
                    break;
                }
            }
            activity
        }

        for version in [Version::V1, Version::V2] {
            let (cc, sc) = configs();
            let mut c = client(
                Arc::new(cc),
                version,
                ServerName::try_from("localhost").unwrap(),
                vec![1, 1, 1],
            )
            .unwrap();
            let mut s = server(Arc::new(sc), version, vec![1, 1, 2]).unwrap();
            let mut ck = None;
            let mut sk = None;
            for _ in 0..16 {
                let a = move_hs(&mut c, &mut s, &mut ck);
                let b = move_hs(&mut s, &mut c, &mut sk);
                if !a && !b {
                    break;
                }
            }
            assert!(!c.is_handshaking() && !s.is_handshaking());
            let (ck, cn) = ck.unwrap();
            let (sk, sn) = sk.unwrap();
            let mut tx = Sender::new(ck.local, cn);
            let mut rx = Receiver::new(sk.remote, sn);
            let cid = [7; 8];
            let now = Instant::now();
            let end = now + Duration::from_secs(3);
            let (pn, first) = tx.seal(&cid, b"a").unwrap();
            assert_eq!(pn, 0);
            assert_eq!(rx.open(&cid, &first, now, end, true).unwrap().payload, b"a");
            assert!(tx.update(true).is_err());
            tx.acknowledged(pn);
            assert!(tx.update(false).is_err());
            let (_, old) = tx.seal(&cid, b"old").unwrap();
            tx.update(true).unwrap();
            assert!(tx.update(true).is_err());
            let (pn, new) = tx.seal(&cid, b"new").unwrap();
            assert_eq!(pn, 2);
            let mut corrupt = new.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            assert_eq!(rx.open(&cid, &corrupt, now, end, true), Err(Error::Crypto));
            assert_eq!(rx.open(&cid, &new, now, end, true).unwrap().number, 2);
            assert_eq!(rx.open(&cid, &old, now, end, true).unwrap().payload, b"old");
            assert_eq!(rx.open(&cid, &old, now, end, true), Err(Error::Duplicate));
            assert_eq!(rx.retirement_deadline(), Some(end));
            rx.expire(end);
            assert_eq!(rx.retirement_deadline(), None);
            // Without the retired key the old packet cannot be authenticated.
            // Crypto also leaves it eligible for stateless-reset detection.
            assert_eq!(rx.open(&cid, &old, end, end, true), Err(Error::Crypto));
            assert_eq!(rx.generation(), 1);
            tx.acknowledged(pn);
            tx.update(true).unwrap();
            let (pn, next) = tx.seal(&cid, b"next").unwrap();
            assert_eq!(pn, 3);
            assert_eq!(
                rx.open(&cid, &next, end, end + Duration::from_secs(3), true)
                    .unwrap()
                    .payload,
                b"next"
            );
        }
    }
}
