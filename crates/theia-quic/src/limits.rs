//! Shared transport resource bounds used by H2/H3 composition and native QUIC.

pub const MAX_BIDI_STREAMS: u32 = 32;
pub const MAX_QUIC_UNI_STREAMS: u32 = 8;
pub const QUIC_STREAM_RECEIVE_BYTES: u32 = 256 * 1024;
pub const QUIC_CONNECTION_RECEIVE_BYTES: u32 = 4 * 1024 * 1024;
pub const QUIC_SEND_WINDOW_BYTES: u64 = 4 * 1024 * 1024;
