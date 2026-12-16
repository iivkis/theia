//! Single versioned production resource and TLS contract for native H2/H3.
//! This is a Theia security policy, not a browser fingerprint or parity claim.
pub const VERSION: u32 = 1;
pub const MAX_HEADER_LIST_BYTES: u32 = 8192;
pub const MAX_PAIR_IDS: u32 = 1024;

/// Only an admitted stream-one with no response frame bytes may be retried.
/// This state is never set by an HTTP, TLS, protocol, OPEN or write error.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HelloOutcome {
    #[default]
    Pending,
    Silent,
    Draining,
    Acked,
}

/// Values supplied by the fixed Own-TLS policy or a verified descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationBounds {
    pub lifetime_min_s: u32,
    pub lifetime_max_s: u32,
    pub volume_min_bytes: u64,
    pub volume_max_bytes: u64,
}

pub const OWN_TLS_ROTATION: RotationBounds = RotationBounds {
    lifetime_min_s: 15,
    lifetime_max_s: 20,
    volume_min_bytes: 32 * 1024 * 1024,
    volume_max_bytes: 64 * 1024 * 1024,
};

pub use theia_quic::limits::{
    MAX_BIDI_STREAMS, MAX_QUIC_UNI_STREAMS, QUIC_CONNECTION_RECEIVE_BYTES, QUIC_SEND_WINDOW_BYTES,
    QUIC_STREAM_RECEIVE_BYTES,
};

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

    pub fn accepts_alpn(self, negotiated: Option<&[u8]>) -> bool {
        negotiated == Some(self.alpn())
    }

    pub fn h2_client(self) -> h2::client::Builder {
        assert_eq!(self, Self::H2);
        let mut builder = h2::client::Builder::new();
        builder.enable_push(false);
        builder.max_header_list_size(MAX_HEADER_LIST_BYTES);
        builder
    }

    pub fn h2_server(self) -> h2::server::Builder {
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
        assert_eq!(MAX_PAIR_IDS, 1024);
        assert_eq!(OWN_TLS_ROTATION.lifetime_min_s, 15);
        assert_eq!(OWN_TLS_ROTATION.lifetime_max_s, 20);
        assert_eq!(OWN_TLS_ROTATION.volume_min_bytes, 32 * 1024 * 1024);
        assert_eq!(OWN_TLS_ROTATION.volume_max_bytes, 64 * 1024 * 1024);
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
