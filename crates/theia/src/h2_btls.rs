//! Native BoringSSL H2 handshake boundary for both product roles.
//! Own-TLS uses the existing complete WebPKI authority during the TLS engine
//! migration. The handshake, CertificateVerify and Finished are BoringSSL's.
//! No fallback to a weaker verifier or to another TLS engine on failure.
use crate::{net::boringssl, transport_policy::Carrier};
use std::pin::Pin;
#[cfg(any(feature = "server-runtime", test))]
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_btls::SslStream;

#[cfg(any(feature = "client-runtime", test))]
mod client {
    use super::*;
    use crate::{net::error::ClientError, own_tls::Trust};
    use btls::ssl::SslConnector;
    #[cfg(feature = "experimental-btls-h2")]
    use btls::{
        ssl::{SslConnectorBuilder, SslMethod, SslVerifyMode},
        x509::store::X509StoreBuilder,
    };
    use tokio::net::TcpStream;

    pub(crate) struct Client {
        connector: SslConnector,
        name: String,
        browser_extensions: bool,
        carrier: Carrier,
        admission: Option<std::sync::Arc<crate::reality_admission::HandshakeAdmission>>,
    }

    #[cfg(feature = "experimental-btls-h2")]
    fn builder() -> Result<SslConnectorBuilder, ClientError> {
        let mut builder = SslConnector::builder(SslMethod::tls()).map_err(|_| ClientError::Tls)?;
        boringssl::full_handshake(&mut builder).map_err(|_| ClientError::Tls)?;
        builder.set_verify(SslVerifyMode::PEER);
        Ok(builder)
    }

    impl Client {
        pub(crate) fn from_trust(name: &str, trust: &Trust) -> Result<Self, ClientError> {
            Self::for_carrier(name, trust, Carrier::H2)
        }

        pub(crate) fn for_carrier(name: &str, trust: &Trust, carrier: Carrier) -> Result<Self, ClientError> {
            let connector = boringssl::connector(name, trust, boringssl::Profile::Carrier(carrier))?;
            Ok(Self { connector, name: name.to_owned(), browser_extensions: false, carrier, admission: None })
        }

        pub(crate) fn for_admission(
            admission: std::sync::Arc<crate::reality_admission::HandshakeAdmission>,
        ) -> Result<Self, ClientError> {
            let branch = admission.branch();
            let carrier = branch.carrier();
            let trust = crate::identity_tls::boring_trust(&admission.scope, admission.public, branch)
                .map_err(|_| ClientError::Tls)?;
            let name = admission.reference.clone();
            let connector = boringssl::connector(&name, &trust, boringssl::Profile::Reality(carrier))?;
            Ok(Self { connector, name, browser_extensions: false, carrier, admission: Some(admission) })
        }

        // Separate explicit measured browser-profile fixture; never a
        // fallback from a rejected Own-TLS or REALITY connection.
        #[cfg(feature = "experimental-btls-h2")]
        pub(crate) fn from_pem(name: &str, pem: &[u8]) -> Result<Self, ClientError> {
            let certificate = btls::x509::X509::from_pem(pem).map_err(|_| ClientError::Configuration)?;
            let mut roots = X509StoreBuilder::new().map_err(|_| ClientError::Configuration)?;
            roots.add_cert(certificate).map_err(|_| ClientError::Configuration)?;
            let mut builder = builder()?;
            builder.set_verify_cert_store(roots.build()).map_err(|_| ClientError::Configuration)?;
            builder.set_grease_enabled(true);
            builder.set_permute_extensions(true);
            builder.set_alpn_protos(b"\x02h2\x08http/1.1").map_err(|_| ClientError::Configuration)?;
            let client = Self { connector: builder.build(), name: name.to_owned(), browser_extensions: true, carrier: Carrier::H2, admission: None };
            client.ssl()?;
            Ok(client)
        }

        pub(crate) fn ssl(&self) -> Result<btls::ssl::Ssl, ClientError> {
            let mut config = self.connector.configure().map_err(|_| ClientError::Tls)?;
            config.set_verify_hostname(true);
            if self.browser_extensions {
                config.add_application_settings(b"h2").map_err(|_| ClientError::Tls)?;
                config.set_alps_use_new_codepoint(true);
            }
            let mut ssl = config.into_ssl(&self.name).map_err(|_| ClientError::Tls)?;
            if let Some(admission) = &self.admission {
                boringssl::client_hello::install(&mut ssl, admission.clone())?;
            }
            Ok(ssl)
        }

        pub(crate) async fn connect(&self, socket: TcpStream) -> Result<Pin<Box<SslStream<TcpStream>>>, ClientError> {
            let mut stream = Box::pin(SslStream::new(self.ssl()?, socket).map_err(|_| ClientError::Tls)?);
            stream.as_mut().connect().await.map_err(|_| ClientError::Tls)?;
            if !boringssl::verified(stream.ssl(), self.carrier) {
                return Err(ClientError::Tls);
            }
            Ok(stream)
        }
    }
}

#[cfg(any(feature = "client-runtime", test))]
pub(crate) use client::Client;

#[cfg(any(feature = "server-runtime", test))]
#[derive(Clone)]
pub(crate) struct Server {
    acceptor: btls::ssl::SslAcceptor,
    carrier: Carrier,
}

#[cfg(any(feature = "server-runtime", test))]
impl Server {
    pub(crate) fn from_der(
        chain: &[rustls_pki_types::CertificateDer<'_>],
        private: &rustls_pki_types::PrivateKeyDer<'_>,
    ) -> Result<Self, crate::net::error::ServerError> {
        Self::for_carrier(chain, private, Carrier::H2)
    }

    pub(crate) fn for_carrier(
        chain: &[rustls_pki_types::CertificateDer<'_>],
        private: &rustls_pki_types::PrivateKeyDer<'_>,
        carrier: Carrier,
    ) -> Result<Self, crate::net::error::ServerError> {
        Self::for_carrier_with(chain, private, carrier, |_| Ok(()))
    }

    pub(crate) fn for_carrier_with(
        chain: &[rustls_pki_types::CertificateDer<'_>],
        private: &rustls_pki_types::PrivateKeyDer<'_>,
        carrier: Carrier,
        configure: impl FnOnce(&mut btls::ssl::SslAcceptorBuilder) -> Result<(), crate::net::error::ServerError>,
    ) -> Result<Self, crate::net::error::ServerError> {
        use btls::{pkey::PKey, ssl::{select_next_proto, AlpnError, SslAcceptor, SslMethod}, x509::X509};
        use crate::net::error::ServerError;
        let (leaf, intermediates) = chain.split_first().ok_or(ServerError::Tls)?;
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).map_err(|_| ServerError::Tls)?;
        boringssl::full_handshake(&mut builder).map_err(|_| ServerError::Tls)?;
        let cert = X509::from_der(leaf.as_ref()).map_err(|_| ServerError::Tls)?;
        builder.set_certificate(&cert).map_err(|_| ServerError::Tls)?;
        for cert in intermediates {
            builder.add_extra_chain_cert(X509::from_der(cert.as_ref()).map_err(|_| ServerError::Tls)?)
                .map_err(|_| ServerError::Tls)?;
        }
        let key = PKey::private_key_from_der(private.secret_der()).map_err(|_| ServerError::Tls)?;
        builder.set_private_key(&key).map_err(|_| ServerError::Tls)?;
        builder.check_private_key().map_err(|_| ServerError::Tls)?;
        let alpn: &'static [u8] = match carrier {
            Carrier::H2 => b"\x02h2",
            Carrier::H3 => b"\x02h3",
        };
        builder.set_alpn_select_callback(move |_, offered| select_next_proto(alpn, offered).ok_or(AlpnError::ALERT_FATAL));
        configure(&mut builder)?;
        Ok(Self { acceptor: builder.build(), carrier })
    }

    pub(crate) fn ssl(&self) -> Result<btls::ssl::Ssl, crate::net::error::ServerError> {
        btls::ssl::Ssl::new(self.acceptor.context()).map_err(|_| crate::net::error::ServerError::Tls)
    }

    pub(crate) async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        &self, socket: S,
    ) -> Result<Pin<Box<SslStream<S>>>, crate::net::error::ServerError> {
        use crate::net::error::ServerError;
        let ssl = self.ssl()?;
        let mut stream = Box::pin(SslStream::new(ssl, socket).map_err(|_| ServerError::Tls)?);
        stream.as_mut().accept().await.map_err(|_| ServerError::Tls)?;
        if !boringssl::verified(stream.ssl(), self.carrier) {
            return Err(ServerError::Tls);
        }
        Ok(stream)
    }
}

#[cfg(all(test, feature = "server-runtime"))]
mod tests {
    use super::*;
    use crate::{net::error::ClientError, own_tls::{Anchor, Trust}};
    use rustls::{pki_types::PrivatePkcs8KeyDer, RootCertStore};
    use sha2::{Digest, Sha256};
    use std::{sync::Arc, time::Duration};
    use tokio::{net::{TcpListener, TcpStream}, time::timeout};

    #[tokio::test]
    async fn own_tls_boringssl_requires_exact_trust_name_and_full_handshake() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().clone();
        let private: rustls_pki_types::PrivateKeyDer<'static> = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into();
        let server = Server::from_der(std::slice::from_ref(&der), &private).unwrap();
        let wrong_key = PrivatePkcs8KeyDer::from(other.key_pair.serialize_der()).into();
        assert!(Server::from_der(std::slice::from_ref(&der), &wrong_key).is_err());
        let mut roots = RootCertStore::empty();
        roots.add(der.clone()).unwrap();
        let anchor = Anchor::from_bytes(Sha256::digest(der.as_ref()).into());
        let wrong_anchor = Anchor::from_bytes(Sha256::digest(other.cert.der().as_ref()).into());
        assert!(Client::from_trust("localhost", &Trust::Roots(crate::pki::TrustRoots::empty())).is_err());
        for (trust, name, accepted) in [
            (Trust::Roots(roots.clone().into()), "localhost", true),
            (Trust::Pinned(anchor), "localhost", true),
            (Trust::Roots(roots.into()), "wrong.invalid", false),
            (Trust::Pinned(anchor), "wrong.invalid", false),
            (Trust::Pinned(wrong_anchor), "localhost", false),
        ] {
            let client = Client::from_trust(name, &trust).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let peer = listener.local_addr().unwrap();
            let (client, server_result) = timeout(Duration::from_secs(5), async {
                tokio::join!(
                    async { client.connect(TcpStream::connect(peer).await.unwrap()).await },
                    async { server.accept(listener.accept().await.unwrap().0).await },
                )
            }).await.unwrap();
            if accepted {
                let client = client.unwrap();
                let server = server_result.unwrap();
                assert!(boringssl::verified(client.ssl(), Carrier::H2) && boringssl::verified(server.ssl(), Carrier::H2));
                assert_eq!(boringssl::peer_certificates(client.ssl()).unwrap()[0], der.as_ref());
                assert_eq!(&boringssl::exporter(client.ssl(), Carrier::H2).unwrap()[..], &boringssl::exporter(server.ssl(), Carrier::H2).unwrap()[..]);
            } else {
                assert!(matches!(client, Err(ClientError::Tls)));
            }
        }
    }

    #[tokio::test]
    async fn boringssl_and_independent_rustls_peer_agree_on_exporter_and_exact_alpn() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().clone();
        let private: rustls_pki_types::PrivateKeyDer<'static> = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into();
        let mut roots = RootCertStore::empty();
        roots.add(der.clone()).unwrap();
        let mut reference_server = crate::transport_policy::Carrier::H2
            .server_tls(vec![der.clone()], private.clone_key()).unwrap();
        for correct_alpn in [true, false] {
            reference_server.alpn_protocols = vec![if correct_alpn { b"h2".to_vec() } else { b"h3".to_vec() }];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(reference_server.clone()));
            let client = Client::from_trust("localhost", &Trust::Roots(roots.clone().into())).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let peer = listener.local_addr().unwrap();
            let (client, reference) = timeout(Duration::from_secs(5), async {
                tokio::join!(
                    async { client.connect(TcpStream::connect(peer).await.unwrap()).await },
                    async { acceptor.accept(listener.accept().await.unwrap().0).await },
                )
            }).await.unwrap();
            if correct_alpn {
                let client = client.unwrap();
                let reference = reference.unwrap();
                let reference_key = reference.get_ref().1.export_keying_material(
                    [0; 32], crate::channel_binding::LABEL, Some(crate::channel_binding::H2)
                ).unwrap();
                assert_eq!(&boringssl::exporter(client.ssl(), Carrier::H2).unwrap()[..], &reference_key);
            } else {
                assert!(matches!(client, Err(ClientError::Tls)));
            }
        }
        let server = Server::from_der(&[der], &private).unwrap();
        let reference = crate::transport_policy::Carrier::H2.client_tls(roots).unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(reference));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();
        let (reference, server) = timeout(Duration::from_secs(5), async {
            tokio::join!(
                async { connector.connect("localhost".try_into().unwrap(), TcpStream::connect(peer).await.unwrap()).await },
                async { server.accept(listener.accept().await.unwrap().0).await },
            )
        }).await.unwrap();
        let reference = reference.unwrap();
        let server = server.unwrap();
        let reference_key = reference.get_ref().1.export_keying_material(
            [0; 32], crate::channel_binding::LABEL, Some(crate::channel_binding::H2)
        ).unwrap();
        assert_eq!(&boringssl::exporter(server.ssl(), Carrier::H2).unwrap()[..], &reference_key);
    }
}
