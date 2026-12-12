//! Raw loopback TLS witnesses. Deliberately independent of Theia's TLS
//! policy wrappers: exact certificate and ALPN choices are fixture inputs.
#![allow(dead_code)]
use btls::{
    pkey::PKey,
    ssl::{
        AlpnError, Ssl, SslAcceptor, SslConnector, SslMethod, SslOptions, SslSessionCacheMode,
        SslVerifyMode, SslVersion,
    },
    x509::{store::X509StoreBuilder, X509},
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::pin::Pin;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_btls::SslStream;

#[derive(Clone)]
pub struct Acceptor(SslAcceptor);

impl Acceptor {
    pub fn new(chain: &[CertificateDer<'_>], key: &PrivateKeyDer<'_>, alpn: &[u8]) -> Self {
        Self::with_group(chain, key, alpn, None)
    }
    pub fn with_group(
        chain: &[CertificateDer<'_>],
        key: &PrivateKeyDer<'_>,
        alpn: &[u8],
        group: Option<&str>,
    ) -> Self {
        let (leaf, intermediates) = chain.split_first().unwrap();
        let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        b.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        b.set_session_cache_mode(SslSessionCacheMode::OFF);
        b.set_options(SslOptions::NO_TICKET);
        b.set_certificate(&X509::from_der(leaf.as_ref()).unwrap())
            .unwrap();
        for cert in intermediates {
            b.add_extra_chain_cert(X509::from_der(cert.as_ref()).unwrap())
                .unwrap();
        }
        b.set_private_key(&PKey::private_key_from_der(key.secret_der()).unwrap())
            .unwrap();
        b.check_private_key().unwrap();
        if let Some(group) = group {
            b.set_curves_list(group).unwrap();
        }
        if !alpn.is_empty() {
            let expected = alpn.to_vec();
            b.set_alpn_select_callback(move |_, mut offered| {
                while let Some((&len, remaining)) = offered.split_first() {
                    let len = usize::from(len);
                    let protocol = remaining.get(..len).ok_or(AlpnError::ALERT_FATAL)?;
                    if protocol == expected.as_slice() {
                        return Ok(protocol);
                    }
                    offered = &remaining[len..];
                }
                Err(AlpnError::ALERT_FATAL)
            });
        }
        Self(b.build())
    }
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        socket: S,
    ) -> Result<Pin<Box<SslStream<S>>>, ()> {
        let ssl = Ssl::new(self.0.context()).map_err(|_| ())?;
        let mut stream = Box::pin(SslStream::new(ssl, socket).map_err(|_| ())?);
        stream.as_mut().accept().await.map_err(|_| ())?;
        Ok(stream)
    }
}

#[derive(Clone)]
pub struct Connector(SslConnector);

impl Connector {
    pub fn new(roots: &[CertificateDer<'_>]) -> Self {
        assert!(!roots.is_empty());
        let mut store = X509StoreBuilder::new().unwrap();
        for root in roots {
            store
                .add_cert(X509::from_der(root.as_ref()).unwrap())
                .unwrap();
        }
        let mut b = SslConnector::bare_builder(SslMethod::tls()).unwrap();
        b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        b.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        b.set_session_cache_mode(SslSessionCacheMode::OFF);
        b.set_options(SslOptions::NO_TICKET);
        b.set_cert_store(store.build());
        b.set_verify(SslVerifyMode::PEER);
        b.set_alpn_protos(b"\x02h2").unwrap();
        Self(b.build())
    }
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        name: &str,
        socket: S,
    ) -> Result<Pin<Box<SslStream<S>>>, ()> {
        let mut config = self.0.configure().map_err(|_| ())?;
        config.set_verify_hostname(true);
        let ssl = config.into_ssl(name).map_err(|_| ())?;
        let mut stream = Box::pin(SslStream::new(ssl, socket).map_err(|_| ())?);
        stream.as_mut().connect().await.map_err(|error| {
            eprintln!("independent loopback TLS handshake failed: {error}");
        })?;
        Ok(stream)
    }
}
