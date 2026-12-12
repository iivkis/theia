//! Shared verified BoringSSL TLS policy. Transport I/O and QUIC packet
//! protection remain owned by their respective engines.
use super::error::ClientError;
use crate::transport_policy::Carrier;
use btls::ssl::{SslContextBuilder, SslOptions, SslRef, SslSessionCacheMode, SslVersion};

pub(crate) fn full_handshake(
    builder: &mut SslContextBuilder,
) -> Result<(), btls::error::ErrorStack> {
    builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    builder.set_session_cache_mode(SslSessionCacheMode::OFF);
    builder.set_options(SslOptions::NO_TICKET);
    // SAFETY: the builder exclusively owns this live SSL_CTX.
    unsafe { btls_sys::SSL_CTX_set_early_data_enabled(builder.as_ptr(), 0) };
    Ok(())
}

pub(crate) fn verified(ssl: &SslRef, carrier: Carrier) -> bool {
    ssl.is_init_finished()
        && !ssl.session_reused()
        && ssl.version2() == Some(SslVersion::TLS1_3)
        && carrier.accepts_alpn(ssl.selected_alpn_protocol())
}

pub(crate) fn exporter(
    ssl: &SslRef,
    carrier: Carrier,
) -> Result<crate::channel_binding::Key, ClientError> {
    if !verified(ssl, carrier) {
        return Err(ClientError::Tls);
    }
    let mut key = zeroize::Zeroizing::new([0; 32]);
    ssl.export_keying_material(
        &mut key[..],
        crate::channel_binding::LABEL_TEXT,
        Some(carrier.alpn()),
    )
    .map_err(|_| ClientError::Tls)?;
    Ok(key)
}

/// Read the original, immutable DER buffers rather than re-encoding X.509.
/// This is required for exact SHA-256 leaf and chain-anchor fingerprints.
/// BoringSSL owns the stack and buffers; only bounded owned copies escape.
pub(crate) fn peer_certificates(ssl: &SslRef) -> Result<Vec<Vec<u8>>, ClientError> {
    use btls_sys as ffi;
    use foreign_types::ForeignTypeRef;
    const MAX_CHAIN: usize = 32;
    const MAX_BYTES: usize = 1024 * 1024;
    // SAFETY: ssl is a live borrowed SSL, and the returned stack is owned
    // by it. The shared borrow is held until all copies are complete.
    let chain = unsafe { ffi::SSL_get0_peer_certificates(ssl.as_ptr()) };
    if chain.is_null() {
        return Err(ClientError::Tls);
    }
    // SAFETY: the typed BoringSSL stack uses the OPENSSL_STACK layout;
    // these are the underlying operations used by the typed stack macros.
    let count = unsafe { ffi::OPENSSL_sk_num(chain.cast()) };
    if count == 0 || count > MAX_CHAIN {
        return Err(ClientError::Tls);
    }
    let mut certificates = Vec::with_capacity(count);
    let mut total = 0usize;
    for index in 0..count {
        // SAFETY: index is within the immutable stack's reported length.
        let buffer =
            unsafe { ffi::OPENSSL_sk_value(chain.cast(), index) }.cast::<ffi::CRYPTO_BUFFER>();
        if buffer.is_null() {
            return Err(ClientError::Tls);
        }
        // SAFETY: non-null CRYPTO_BUFFER is borrowed from the live stack.
        let (length, data) = unsafe {
            (
                ffi::CRYPTO_BUFFER_len(buffer),
                ffi::CRYPTO_BUFFER_data(buffer),
            )
        };
        total = total.checked_add(length).ok_or(ClientError::Tls)?;
        if data.is_null() || length == 0 || total > MAX_BYTES {
            return Err(ClientError::Tls);
        }
        // SAFETY: data points to length readable bytes in that buffer,
        // length is nonzero and bounded; no borrowed slice escapes.
        certificates.push(unsafe { std::slice::from_raw_parts(data, length) }.to_vec());
    }
    Ok(certificates)
}

/// Explicit probe/transport policy. Application TLS retains TLS 1.2/1.3;
/// every carrier and reference witness requires a full TLS 1.3 handshake.
#[derive(Clone, Copy)]
pub(crate) enum Profile {
    Carrier(Carrier),
    #[cfg(any(feature = "client-runtime", test))]
    Reality(Carrier),
    ReferenceH2,
    Http11,
    Application,
    ApplicationH2,
    ApplicationHttp11,
}

impl Profile {
    fn alpn(self) -> &'static [u8] {
        match self {
            Self::Carrier(Carrier::H2) | Self::ReferenceH2 | Self::ApplicationH2 => b"\x02h2",
            Self::Carrier(Carrier::H3) => b"\x02h3",
            #[cfg(any(feature = "client-runtime", test))]
            Self::Reality(Carrier::H2) => b"\x02h2",
            #[cfg(any(feature = "client-runtime", test))]
            Self::Reality(Carrier::H3) => b"\x02h3",
            Self::Http11 | Self::ApplicationHttp11 => b"\x08http/1.1",
            Self::Application => b"",
        }
    }

    fn application(self) -> bool {
        matches!(
            self,
            Self::Application | Self::ApplicationH2 | Self::ApplicationHttp11
        )
    }
}

/// A verified connector with only the caller's trust roots, no implicit OS
/// roots and no resumption. The direct WebPKI certificate verifier preserves
/// the existing chain/name/time/usage policy for every BoringSSL client.
pub(crate) fn connector(
    name: &str,
    trust: &crate::own_tls::Trust,
    profile: Profile,
) -> Result<btls::ssl::SslConnector, ClientError> {
    use btls::ssl::{SslAlert, SslConnector, SslMethod, SslVerifyError, SslVerifyMode};
    use btls::x509::store::X509StoreBuilder;
    use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
    let expected = ServerName::try_from(name.to_owned()).map_err(|_| ClientError::Configuration)?;
    if !matches!(&expected, ServerName::DnsName(_)) || !trust.usable() {
        return Err(ClientError::Tls);
    }
    let trust = trust.clone();
    let mut builder = SslConnector::builder(SslMethod::tls()).map_err(|_| ClientError::Tls)?;
    full_handshake(&mut builder).map_err(|_| ClientError::Tls)?;
    // The pinned BoringSSL default verify list omits Ed25519 even though
    // its signer and TLS 1.3 verifier implement it. Explicitly advertise
    // the supported modern CertificateVerify algorithms on our carriers.
    // Keep external reference/application fingerprints unchanged.
    let carrier = matches!(profile, Profile::Carrier(_));
    #[cfg(any(feature = "client-runtime", test))]
    let carrier = carrier || matches!(profile, Profile::Reality(_));
    if carrier {
        use btls::ssl::SslSignatureAlgorithm as Sig;
        builder
            .set_verify_algorithm_prefs(&[
                Sig::ECDSA_SECP256R1_SHA256,
                Sig::RSA_PSS_RSAE_SHA256,
                Sig::RSA_PKCS1_SHA256,
                Sig::ECDSA_SECP384R1_SHA384,
                Sig::RSA_PSS_RSAE_SHA384,
                Sig::RSA_PKCS1_SHA384,
                Sig::RSA_PSS_RSAE_SHA512,
                Sig::RSA_PKCS1_SHA512,
                Sig::ED25519,
            ])
            .map_err(|_| ClientError::Tls)?;
    }
    if profile.application() {
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(|_| ClientError::Tls)?;
    }
    if matches!(profile, Profile::ReferenceH2) {
        builder
            .set_curves_list("X25519")
            .map_err(|_| ClientError::Tls)?;
    }
    #[cfg(any(feature = "client-runtime", test))]
    if matches!(profile, Profile::Reality(_)) {
        builder
            .set_curves_list("X25519")
            .map_err(|_| ClientError::Tls)?;
    }
    if !profile.alpn().is_empty() {
        builder
            .set_alpn_protos(profile.alpn())
            .map_err(|_| ClientError::Tls)?;
    }
    builder
        .set_verify_cert_store(
            X509StoreBuilder::new()
                .map_err(|_| ClientError::Tls)?
                .build(),
        )
        .map_err(|_| ClientError::Tls)?;
    builder.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
        let refused = || SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE);
        let certs = peer_certificates(ssl)
            .map_err(|_| refused())?
            .into_iter()
            .map(CertificateDer::from)
            .collect::<Vec<_>>();
        let (leaf, intermediates) = certs.split_first().ok_or_else(refused)?;
        trust
            .verify_chain(leaf, intermediates, &expected, UnixTime::now())
            .map_err(|_| refused())
    });
    Ok(builder.build())
}

pub(crate) fn client_ssl(
    connector: &btls::ssl::SslConnector,
    name: &str,
) -> Result<btls::ssl::Ssl, ClientError> {
    let mut config = connector.configure().map_err(|_| ClientError::Tls)?;
    config.set_verify_hostname(true);
    config.into_ssl(name).map_err(|_| ClientError::Tls)
}

// The native hook is installed on a fresh SSL before either TCP or QUIC
// sets its client handshake state. The SSL owns the typed admission data.
#[cfg(any(feature = "client-runtime", test))]
pub(crate) mod client_hello {
    use crate::{
        net::error::ClientError,
        reality_admission::{HandshakeAdmission, MAX_HELLO},
    };
    use btls::{
        ex_data::Index,
        ssl::{Ssl, SslRef},
    };
    use btls_sys as ffi;
    use foreign_types::{ForeignType, ForeignTypeRef};
    use std::sync::{Arc, OnceLock};

    fn index() -> Option<Index<Ssl, Arc<HandshakeAdmission>>> {
        static INDEX: OnceLock<Option<Index<Ssl, Arc<HandshakeAdmission>>>> = OnceLock::new();
        *INDEX.get_or_init(|| Ssl::new_ex_index().ok())
    }

    unsafe extern "C" fn random(
        ssl: *mut ffi::SSL,
        hello: *const u8,
        len: usize,
        out: *mut u8,
    ) -> i32 {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if ssl.is_null() || hello.is_null() || out.is_null() || !(38..=MAX_HELLO).contains(&len)
            {
                return 0;
            }
            // SAFETY: the patched library supplies a live SSL and bounded
            // immutable encoded handshake for this synchronous invocation.
            let ssl = unsafe { SslRef::from_ptr(ssl) };
            let Some(input) = index().and_then(|i| ssl.ex_data(i)) else {
                return 0;
            };
            let message = unsafe { std::slice::from_raw_parts(hello, len) };
            let Ok(marker) = input.before_transcript(message) else {
                return 0;
            };
            // SAFETY: the native caller supplies a distinct 32-byte buffer.
            unsafe { std::ptr::copy_nonoverlapping(marker.as_ptr(), out, marker.len()) };
            1
        }))
        .unwrap_or(0)
    }

    pub(crate) fn install(
        ssl: &mut Ssl,
        input: Arc<HandshakeAdmission>,
    ) -> Result<(), ClientError> {
        let index = index().ok_or(ClientError::Tls)?;
        if ssl.ex_data(index).is_some() {
            return Err(ClientError::Tls);
        }
        ssl.set_ex_data(index, input);
        if ssl.ex_data(index).is_none() {
            return Err(ClientError::Tls);
        }
        // SAFETY: the SSL is exclusively owned and not yet started;
        // the static callback uses only SSL-owned ex-data.
        if unsafe { ffi::SSL_set_theia_client_hello_random_cb(ssl.as_ptr(), Some(random)) } != 1 {
            return Err(ClientError::Tls);
        }
        Ok(())
    }
}

pub(crate) fn quic_client(
    name: &str,
    trust: &crate::own_tls::Trust,
) -> Result<crate::quic_core::handshake_udp::Config, ClientError> {
    let connector = connector(name, trust, Profile::Carrier(Carrier::H3))?;
    let name = name.to_owned();
    Ok(crate::quic_core::handshake_udp::Config::Boring {
        server: false,
        factory: std::sync::Arc::new(move || client_ssl(&connector, &name).map_err(|_| ())),
    })
}

#[derive(Debug)]
pub(crate) struct TlsFailure;

impl std::fmt::Display for TlsFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TLS verification or handshake failed")
    }
}

impl std::error::Error for TlsFailure {}

/// Handshake only. Callers must still check exact protocol/ALPN where
/// required by their evidence contract; a missing ALPN is not inferred.
pub(crate) async fn connect<S>(
    ssl: btls::ssl::Ssl,
    socket: S,
) -> Result<std::pin::Pin<Box<tokio_btls::SslStream<S>>>, std::io::Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut stream = Box::pin(
        tokio_btls::SslStream::new(ssl, socket).map_err(|_| std::io::Error::other(TlsFailure))?,
    );
    stream.as_mut().connect().await.map_err(|error| {
        error.into_io_error().unwrap_or_else(|error| {
            // BoringSSL reports transport EOF as SSL_ERROR_SYSCALL with
            // neither an underlying io::Error nor an SSL error stack.
            // Do not turn that into a certificate/security rejection.
            // All SSL alerts and actual library errors remain TLS failures.
            if error.code() == btls::ssl::ErrorCode::SYSCALL && error.ssl_error().is_none() {
                std::io::Error::from(std::io::ErrorKind::UnexpectedEof)
            } else {
                std::io::Error::other(TlsFailure)
            }
        })
    })?;
    if !stream.ssl().is_init_finished() || stream.ssl().session_reused() {
        return Err(std::io::Error::other(TlsFailure));
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn raw_transport_eof_is_not_a_certificate_rejection() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = crate::pki::TrustRoots::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let connector = connector(
            "localhost",
            &crate::own_tls::Trust::Roots(roots),
            Profile::ApplicationHttp11,
        )
        .unwrap();
        let ssl = client_ssl(&connector, "localhost").unwrap();
        let (client, mut peer) = tokio::io::duplex(64 * 1024);
        let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(connect(ssl, client), async move {
                // Consume an actual ClientHello record, then close without
                // any TLS response or alert. No identity evidence exists.
                let mut header = [0; 5];
                peer.read_exact(&mut header).await.unwrap();
                assert_eq!(header[0], 22);
                let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
                assert!((1..=16_384).contains(&length));
                let mut body = vec![0; length];
                peer.read_exact(&mut body).await.unwrap();
                assert_eq!(body[0], 1);
            })
        })
        .await
        .unwrap();
        let error = result.err().expect("EOF must never authenticate a peer");
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }
}
