//! Single versioned production resource and TLS contract for native H2/H3.
//! This is a Theia security policy, not a browser fingerprint or parity claim.
pub const VERSION: u32 = 1;
pub const MAX_HEADER_LIST_BYTES: u32 = 8192;
pub const MAX_BIDI_STREAMS: u32 = 32;
pub const MAX_QUIC_UNI_STREAMS: u32 = 8;
pub const QUIC_STREAM_RECEIVE_BYTES: u32 = 256 * 1024;
pub const QUIC_CONNECTION_RECEIVE_BYTES: u32 = 4 * 1024 * 1024;
pub const QUIC_SEND_WINDOW_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    H2,
    H3,
}

impl Carrier {
    pub const fn alpn(self) -> &'static [u8] {
        match self {
            Self::H2 => b"h2",
            Self::H3 => b"h3",
        }
    }

    pub(crate) fn accepts_alpn(self, negotiated: Option<&[u8]>) -> bool {
        negotiated == Some(self.alpn())
    }

    pub(crate) fn h2_client(self) -> h2::client::Builder {
        assert_eq!(self, Self::H2);
        let mut builder = h2::client::Builder::new();
        builder.enable_push(false);
        builder.max_header_list_size(MAX_HEADER_LIST_BYTES);
        builder
    }

    pub(crate) fn h2_server(self) -> h2::server::Builder {
        assert_eq!(self, Self::H2);
        let mut builder = h2::server::Builder::new();
        builder.max_concurrent_streams(MAX_BIDI_STREAMS);
        builder.max_header_list_size(MAX_HEADER_LIST_BYTES);
        builder
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_carriers_have_exact_tls_and_resource_contract() {
        assert_eq!(VERSION, 1);
        assert_eq!(MAX_HEADER_LIST_BYTES, 8192);
        assert_eq!(MAX_BIDI_STREAMS, 32);
        assert_eq!(MAX_QUIC_UNI_STREAMS, 8);
        assert_eq!(QUIC_STREAM_RECEIVE_BYTES, 262144);
        assert_eq!(QUIC_CONNECTION_RECEIVE_BYTES, 4194304);
        assert_eq!(QUIC_SEND_WINDOW_BYTES, 4194304);
        for (carrier, wrong) in [(Carrier::H2, Carrier::H3), (Carrier::H3, Carrier::H2)] {
            assert!(carrier.accepts_alpn(Some(carrier.alpn())));
            assert!(!carrier.accepts_alpn(Some(wrong.alpn())));
            assert!(!carrier.accepts_alpn(None));
        }
    }
}
