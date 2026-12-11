//! Shared verified BoringSSL TLS policy. Transport I/O and QUIC packet
//! protection remain owned by their respective engines.
use super::error::ClientError;
use crate::transport_policy::Carrier;
use btls::ssl::{SslContextBuilder, SslOptions, SslRef, SslSessionCacheMode, SslVersion};

pub(crate) fn full_handshake(builder: &mut SslContextBuilder) -> Result<(), btls::error::ErrorStack> {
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

pub(crate) fn exporter(ssl: &SslRef, carrier: Carrier) -> Result<crate::channel_binding::Key, ClientError> {
    if !verified(ssl, carrier) {
        return Err(ClientError::Tls);
    }
    let mut key = zeroize::Zeroizing::new([0; 32]);
    ssl.export_keying_material(
        &mut key[..],
        crate::channel_binding::LABEL_TEXT,
        Some(carrier.alpn()),
    ).map_err(|_| ClientError::Tls)?;
    Ok(key)
}

/// Read the original, immutable DER buffers rather than re-encoding X.509.
/// This is required for exact SHA-256 leaf and chain-anchor fingerprints.
/// BoringSSL owns the stack and buffers; only bounded owned copies escape.
#[cfg(any(feature = "client-runtime", test))]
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
        let buffer = unsafe { ffi::OPENSSL_sk_value(chain.cast(), index) }.cast::<ffi::CRYPTO_BUFFER>();
        if buffer.is_null() {
            return Err(ClientError::Tls);
        }
        // SAFETY: non-null CRYPTO_BUFFER is borrowed from the live stack.
        let (length, data) = unsafe {
            (ffi::CRYPTO_BUFFER_len(buffer), ffi::CRYPTO_BUFFER_data(buffer))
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
