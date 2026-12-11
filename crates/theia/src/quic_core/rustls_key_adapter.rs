//! Temporary adapter to the old packet codec ABI. No TLS handshake or key
//! derivation is performed by Rustls here. Delete when the codec and key
//! update owner have moved to native key types.
use super::key_material::{self, DirectionalKeys, PacketKey};
use super::wire::Version;
use ring::aead;
use rustls::{quic, Error};

struct Header(aead::quic::HeaderProtectionKey);
impl quic::HeaderProtectionKey for Header {
    fn encrypt_in_place(&self, sample: &[u8], first: &mut u8, pn: &mut [u8]) -> Result<(), Error> {
        key_material::header_mask(&self.0, sample, first, pn, false).map_err(|_| Error::EncryptError)
    }

    fn decrypt_in_place(&self, sample: &[u8], first: &mut u8, pn: &mut [u8]) -> Result<(), Error> {
        key_material::header_mask(&self.0, sample, first, pn, true).map_err(|_| Error::DecryptError)
    }

    fn sample_len(&self) -> usize {
        self.0.algorithm().sample_len()
    }
}

impl quic::PacketKey for PacketKey {
    fn encrypt_in_place(&self, pn: u64, header: &[u8], payload: &mut [u8]) -> Result<quic::Tag, Error> {
        self.seal(pn, header, payload).map(|tag| quic::Tag::from(tag.as_ref()))
            .map_err(|_| Error::EncryptError)
    }

    fn decrypt_in_place<'a>(&self, pn: u64, header: &[u8], payload: &'a mut [u8]) -> Result<&'a [u8], Error> {
        self.open(pn, header, payload).map_err(|_| Error::DecryptError)
    }

    fn tag_len(&self) -> usize { 16 }

    fn confidentiality_limit(&self) -> u64 { PacketKey::confidentiality_limit(self) }

    fn integrity_limit(&self) -> u64 { PacketKey::integrity_limit(self) }
}

impl From<DirectionalKeys> for quic::DirectionalKeys {
    fn from(keys: DirectionalKeys) -> Self {
        Self { header: Box::new(Header(keys.header)), packet: Box::new(keys.packet) }
    }
}

pub(super) fn initial_pair(version: Version, dcid: &[u8], server: bool) -> Result<quic::Keys, key_material::Error> {
    let local = key_material::initial(version, dcid, server)?.keys()?.into();
    let remote = key_material::initial(version, dcid, !server)?.keys()?.into();
    Ok(quic::Keys { local, remote })
}
