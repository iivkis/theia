//! Native BoringSSL H2 handshake boundary for both product roles.
//! Own-TLS uses the existing complete WebPKI authority during the TLS engine
//! migration. The handshake, CertificateVerify and Finished are BoringSSL's.
//! No fallback to a weaker verifier or to another TLS engine on failure.
use btls::ssl::{SslContextBuilder, SslOptions, SslRef, SslSessionCacheMode, SslVersion};
use std::pin::Pin;
#[cfg(feature = "server-runtime")]
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_btls::SslStream;

fn full_handshake(builder: &mut SslContextBuilder) -> Result<(), btls::error::ErrorStack> {
    builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    builder.set_session_cache_mode(SslSessionCacheMode::OFF);
    builder.set_options(SslOptions::NO_TICKET);
    Ok(())
}

pub(crate) fn verified(ssl: &SslRef) -> bool {
    ssl.is_init_finished()
        && !ssl.session_reused()
        && ssl.version2() == Some(SslVersion::TLS1_3)
        && crate::transport_policy::Carrier::H2.accepts_alpn(ssl.selected_alpn_protocol())
}

pub(crate) fn exporter(ssl: &SslRef) -> Result<crate::channel_binding::Key, crate::net::error::ClientError> {
    use crate::net::error::ClientError;
    if !verified(ssl) {
        return Err(ClientError::Tls);
    }
    let mut key = zeroize::Zeroizing::new([0; 32]);
    ssl.export_keying_material(
        &mut key[..],
        crate::channel_binding::LABEL_TEXT,
        Some(crate::channel_binding::H2),
    ).map_err(|_| ClientError::Tls)?;
    Ok(key)
}

#[cfg(any(feature = "client-runtime", test))]
mod client {
    use super::*;
    use crate::{net::error::ClientError, own_tls::Trust};
    use btls::{
        ssl::{SslAlert, SslConnector, SslConnectorBuilder, SslMethod, SslVerifyError, SslVerifyMode},
        x509::store::X509StoreBuilder,
    };
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use tokio::net::TcpStream;

    pub(crate) struct Client {
        connector: SslConnector,
        name: String,
        browser_extensions: bool,
    }

    fn builder() -> Result<SslConnectorBuilder, ClientError> {
        let mut builder = SslConnector::builder(SslMethod::tls()).map_err(|_| ClientError::Tls)?;
        full_handshake(&mut builder).map_err(|_| ClientError::Tls)?;
        builder.set_verify(SslVerifyMode::PEER);
        Ok(builder)
    }

    impl Client {
        pub(crate) fn from_trust(name: &str, trust: &Trust) -> Result<Self, ClientError> {
            let expected = ServerName::try_from(name.to_owned()).map_err(|_| ClientError::Configuration)?;
            let verifier = trust.verifier().map_err(|_| ClientError::Tls)?;
            let mut builder = builder()?;
            // No implicit system trust. The exact configured authority is the
            // only certificate acceptance predicate in this transitional adapter.
            builder.set_verify_cert_store(
                X509StoreBuilder::new().map_err(|_| ClientError::Tls)?.build()
            ).map_err(|_| ClientError::Tls)?;
            builder.set_alpn_protos(b"\x02h2").map_err(|_| ClientError::Tls)?;
            builder.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
                let refused = || SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE);
                let chain = ssl.peer_cert_chain().ok_or_else(refused)?;
                if chain.is_empty() || chain.len() > 32 {
                    return Err(refused());
                }
                // On the client side BoringSSL's peer chain includes the leaf.
                let certs = chain.iter().map(|cert| {
                    cert.to_der().map(CertificateDer::from).map_err(|_| refused())
                }).collect::<Result<Vec<_>, _>>()?;
                let (leaf, intermediates) = certs.split_first().ok_or_else(refused)?;
                verifier.verify_server_cert(
                    leaf, intermediates, &expected,
                    ssl.ocsp_status().unwrap_or_default(), UnixTime::now(),
                ).map_err(|_| refused())?;
                Ok(())
            });
            Ok(Self { connector: builder.build(), name: name.to_owned(), browser_extensions: false })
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
            let client = Self { connector: builder.build(), name: name.to_owned(), browser_extensions: true };
            client.ssl()?;
            Ok(client)
        }

        fn ssl(&self) -> Result<btls::ssl::Ssl, ClientError> {
            let mut config = self.connector.configure().map_err(|_| ClientError::Tls)?;
            config.set_verify_hostname(true);
            if self.browser_extensions {
                config.add_application_settings(b"h2").map_err(|_| ClientError::Tls)?;
                config.set_alps_use_new_codepoint(true);
            }
            config.into_ssl(&self.name).map_err(|_| ClientError::Tls)
        }

        pub(crate) async fn connect(&self, socket: TcpStream) -> Result<Pin<Box<SslStream<TcpStream>>>, ClientError> {
            let mut stream = Box::pin(SslStream::new(self.ssl()?, socket).map_err(|_| ClientError::Tls)?);
            stream.as_mut().connect().await.map_err(|_| ClientError::Tls)?;
            if !verified(stream.ssl()) {
                return Err(ClientError::Tls);
            }
            Ok(stream)
        }
    }
}

#[cfg(any(feature = "client-runtime", test))]
pub(crate) use client::Client;

#[cfg(feature = "server-runtime")]
#[derive(Clone)]
pub(crate) struct Server(btls::ssl::SslAcceptor);

#[cfg(feature = "server-runtime")]
impl Server {
    pub(crate) fn from_der(
        chain: &[rustls::pki_types::CertificateDer<'_>],
        private: &rustls::pki_types::PrivateKeyDer<'_>,
    ) -> Result<Self, crate::net::error::ServerError> {
        use btls::{pkey::PKey, ssl::{select_next_proto, AlpnError, SslAcceptor, SslMethod}, x509::X509};
        use crate::net::error::ServerError;
        let (leaf, intermediates) = chain.split_first().ok_or(ServerError::Tls)?;
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).map_err(|_| ServerError::Tls)?;
        full_handshake(&mut builder).map_err(|_| ServerError::Tls)?;
        let cert = X509::from_der(leaf.as_ref()).map_err(|_| ServerError::Tls)?;
        builder.set_certificate(&cert).map_err(|_| ServerError::Tls)?;
        for cert in intermediates {
            builder.add_extra_chain_cert(X509::from_der(cert.as_ref()).map_err(|_| ServerError::Tls)?)
                .map_err(|_| ServerError::Tls)?;
        }
        let key = PKey::private_key_from_der(private.secret_der()).map_err(|_| ServerError::Tls)?;
        builder.set_private_key(&key).map_err(|_| ServerError::Tls)?;
        builder.check_private_key().map_err(|_| ServerError::Tls)?;
        builder.set_alpn_select_callback(|_, offered| select_next_proto(b"\x02h2", offered).ok_or(AlpnError::ALERT_FATAL));
        Ok(Self(builder.build()))
    }

    pub(crate) async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        &self, socket: S,
    ) -> Result<Pin<Box<SslStream<S>>>, crate::net::error::ServerError> {
        use crate::net::error::ServerError;
        let ssl = btls::ssl::Ssl::new(self.0.context()).map_err(|_| ServerError::Tls)?;
        let mut stream = Box::pin(SslStream::new(ssl, socket).map_err(|_| ServerError::Tls)?);
        stream.as_mut().accept().await.map_err(|_| ServerError::Tls)?;
        if !verified(stream.ssl()) {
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
        let private = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into();
        let server = Server::from_der(&[der.clone()], &private).unwrap();
        let wrong_key = PrivatePkcs8KeyDer::from(other.key_pair.serialize_der()).into();
        assert!(Server::from_der(&[der.clone()], &wrong_key).is_err());
        let mut roots = RootCertStore::empty();
        roots.add(der.clone()).unwrap();
        let anchor = Anchor::from_bytes(Sha256::digest(der.as_ref()).into());
        let wrong_anchor = Anchor::from_bytes(Sha256::digest(other.cert.der().as_ref()).into());
        assert!(Client::from_trust("localhost", &Trust::Roots(RootCertStore::empty())).is_err());
        for (trust, name, accepted) in [
            (Trust::Roots(roots.clone()), "localhost", true),
            (Trust::Pinned(anchor), "localhost", true),
            (Trust::Roots(roots), "wrong.invalid", false),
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
                assert!(verified(client.ssl()) && verified(server.ssl()));
                assert_eq!(&exporter(client.ssl()).unwrap()[..], &exporter(server.ssl()).unwrap()[..]);
            } else {
                assert!(matches!(client, Err(ClientError::Tls)));
            }
        }
    }

    #[tokio::test]
    async fn boringssl_and_independent_rustls_peer_agree_on_exporter_and_exact_alpn() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().clone();
        let private = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()).into();
        let mut roots = RootCertStore::empty();
        roots.add(der.clone()).unwrap();
        let mut reference_server = crate::transport_policy::Carrier::H2
            .server_tls(vec![der.clone()], private.clone_key()).unwrap();
        for correct_alpn in [true, false] {
            reference_server.alpn_protocols = vec![if correct_alpn { b"h2".to_vec() } else { b"h3".to_vec() }];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(reference_server.clone()));
            let client = Client::from_trust("localhost", &Trust::Roots(roots.clone())).unwrap();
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
                assert_eq!(&exporter(client.ssl()).unwrap()[..], &reference_key);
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
        assert_eq!(&exporter(server.ssl()).unwrap()[..], &reference_key);
    }
}
