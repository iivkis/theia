//! Transitional incoming legacy TLS key adapter. The native BoringSSL
//! handshake and Initial packet paths never instantiate these wrappers.
use super::key_material::{CodecKeys, Error, HeaderProtection, KeyPair, PacketProtection};
use rustls::quic;

struct Header(Box<dyn quic::HeaderProtectionKey>);

impl HeaderProtection for Header {
    fn encrypt_in_place(&self, sample: &[u8], first: &mut u8, pn: &mut [u8]) -> Result<(), Error> {
        self.0.encrypt_in_place(sample, first, pn).map_err(|_| Error)
    }

    fn decrypt_in_place(&self, sample: &[u8], first: &mut u8, pn: &mut [u8]) -> Result<(), Error> {
        self.0.decrypt_in_place(sample, first, pn).map_err(|_| Error)
    }

    fn sample_len(&self) -> usize { self.0.sample_len() }
}

struct Packet(Box<dyn quic::PacketKey>);

impl PacketProtection for Packet {
    fn encrypt_in_place(&self, pn: u64, header: &[u8], payload: &mut [u8]) -> Result<[u8; 16], Error> {
        self.0.encrypt_in_place(pn, header, payload).map_err(|_| Error)?
            .as_ref().try_into().map_err(|_| Error)
    }

    fn decrypt_in_place<'a>(&self, pn: u64, header: &[u8], payload: &'a mut [u8]) -> Result<&'a [u8], Error> {
        self.0.decrypt_in_place(pn, header, payload).map_err(|_| Error)
    }

    fn confidentiality_limit(&self) -> u64 { self.0.confidentiality_limit() }

    fn integrity_limit(&self) -> u64 { self.0.integrity_limit() }
}

pub(super) fn packet(key: Box<dyn quic::PacketKey>) -> Box<dyn PacketProtection> {
    Box::new(Packet(key))
}

impl From<quic::DirectionalKeys> for CodecKeys {
    fn from(keys: quic::DirectionalKeys) -> Self {
        Self { header: Box::new(Header(keys.header)), packet: packet(keys.packet) }
    }
}

impl From<quic::Keys> for KeyPair {
    fn from(keys: quic::Keys) -> Self {
        Self { local: keys.local.into(), remote: keys.remote.into() }
    }
}
