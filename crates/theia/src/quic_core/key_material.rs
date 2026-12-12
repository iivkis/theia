//! RFC 9001/9369 key derivation, independent of the TLS handshake engine.
//! Ring provides HKDF/AEAD/header protection; no new cryptographic primitive.
use super::wire::Version;
use ring::{aead, hkdf};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Suite {
    Aes128,
    Aes256,
    ChaCha20,
}

impl Suite {
    pub fn from_tls_id(id: u16) -> Result<Self, Error> {
        match id {
            0x1301 => Ok(Self::Aes128),
            0x1302 => Ok(Self::Aes256),
            0x1303 => Ok(Self::ChaCha20),
            _ => Err(Error),
        }
    }

    fn digest_len(self) -> usize {
        match self {
            Self::Aes256 => 48,
            _ => 32,
        }
    }

    fn hkdf(self) -> hkdf::Algorithm {
        match self {
            Self::Aes256 => hkdf::HKDF_SHA384,
            _ => hkdf::HKDF_SHA256,
        }
    }

    fn aead(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128 => &aead::AES_128_GCM,
            Self::Aes256 => &aead::AES_256_GCM,
            Self::ChaCha20 => &aead::CHACHA20_POLY1305,
        }
    }

    fn hp(self) -> &'static aead::quic::Algorithm {
        match self {
            Self::Aes128 => &aead::quic::AES_128,
            Self::Aes256 => &aead::quic::AES_256,
            Self::ChaCha20 => &aead::quic::CHACHA20,
        }
    }
}

struct Size(usize);
impl hkdf::KeyType for Size {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand(key: &hkdf::Prk, label: &[u8], output: &mut [u8]) -> Result<(), Error> {
    let len = u16::try_from(output.len()).map_err(|_| Error)?;
    let label_len = u8::try_from(6 + label.len()).map_err(|_| Error)?;
    let mut info = Vec::with_capacity(10 + label.len());
    info.extend_from_slice(&len.to_be_bytes());
    info.push(label_len);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0); // empty context
    key.expand(&[&info], Size(output.len()))
        .map_err(|_| Error)?
        .fill(output)
        .map_err(|_| Error)
}

struct Labels {
    key: &'static [u8],
    iv: &'static [u8],
    hp: &'static [u8],
    update: &'static [u8],
}

fn labels(version: Version) -> Labels {
    match version {
        Version::V1 => Labels {
            key: b"quic key",
            iv: b"quic iv",
            hp: b"quic hp",
            update: b"quic ku",
        },
        Version::V2 => Labels {
            key: b"quicv2 key",
            iv: b"quicv2 iv",
            hp: b"quicv2 hp",
            update: b"quicv2 ku",
        },
    }
}

/// One direction only; never use a receive secret to construct send keys.
/// No Debug or Clone implementation may expose/copy secret material.
pub struct TrafficSecret {
    suite: Suite,
    version: Version,
    bytes: Zeroizing<Vec<u8>>,
}

impl TrafficSecret {
    pub fn new(suite: Suite, version: Version, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != suite.digest_len() {
            return Err(Error);
        }
        Ok(Self {
            suite,
            version,
            bytes: Zeroizing::new(bytes.to_vec()),
        })
    }

    fn prk(&self) -> hkdf::Prk {
        hkdf::Prk::new_less_safe(self.suite.hkdf(), &self.bytes)
    }

    pub fn keys(&self) -> Result<DirectionalKeys, Error> {
        let labels = labels(self.version);
        let prk = self.prk();
        let mut hp = Zeroizing::new(vec![0; self.suite.aead().key_len()]);
        expand(&prk, labels.hp, &mut hp)?;
        let header =
            aead::quic::HeaderProtectionKey::new(self.suite.hp(), &hp).map_err(|_| Error)?;
        Ok(DirectionalKeys {
            header,
            packet: self.packet_key()?,
        })
    }

    pub fn packet_key(&self) -> Result<PacketKey, Error> {
        let labels = labels(self.version);
        let prk = self.prk();
        let mut key = Zeroizing::new(vec![0; self.suite.aead().key_len()]);
        let mut iv = Zeroizing::new([0; 12]);
        expand(&prk, labels.key, &mut key)?;
        expand(&prk, labels.iv, &mut iv[..])?;
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(self.suite.aead(), &key).map_err(|_| Error)?,
        );
        Ok(PacketKey {
            key,
            iv,
            suite: self.suite,
        })
    }

    /// QUIC key updates retain the header protection key. Only the traffic
    /// secret, packet AEAD key and IV evolve.
    pub fn next_secret(&self) -> Result<Self, Error> {
        let mut bytes = Zeroizing::new(vec![0; self.suite.digest_len()]);
        expand(&self.prk(), labels(self.version).update, &mut bytes)?;
        Ok(Self {
            suite: self.suite,
            version: self.version,
            bytes,
        })
    }
}

/// Initial secrets are public and are NOT evidence of peer authentication.
pub fn initial(version: Version, dcid: &[u8], server: bool) -> Result<TrafficSecret, Error> {
    const V1: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    const V2: [u8; 20] = [
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
        0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
    ];
    if dcid.len() > 20 {
        return Err(Error);
    }
    let salt = match version {
        Version::V1 => &V1,
        Version::V2 => &V2,
    };
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(dcid);
    let mut bytes = Zeroizing::new(vec![0; 32]);
    expand(
        &prk,
        if server { b"server in" } else { b"client in" },
        &mut bytes,
    )?;
    Ok(TrafficSecret {
        suite: Suite::Aes128,
        version,
        bytes,
    })
}

/// Transport-owned packet codec ABI. TLS providers transfer their key
/// objects at the handshake boundary; native paths never depend on their
/// packet traits.
pub trait PacketProtection: Send + Sync {
    fn encrypt_in_place(
        &self,
        pn: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; 16], Error>;
    fn decrypt_in_place<'a>(
        &self,
        pn: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error>;
    fn confidentiality_limit(&self) -> u64;
    fn integrity_limit(&self) -> u64;
    fn tag_len(&self) -> usize {
        16
    }
}

pub trait HeaderProtection: Send + Sync {
    fn encrypt_in_place(&self, sample: &[u8], first: &mut u8, pn: &mut [u8]) -> Result<(), Error>;
    fn decrypt_in_place(&self, sample: &[u8], first: &mut u8, pn: &mut [u8]) -> Result<(), Error>;
    fn sample_len(&self) -> usize;
}

pub struct CodecKeys {
    pub(crate) header: Box<dyn HeaderProtection>,
    pub(crate) packet: Box<dyn PacketProtection>,
}

pub struct KeyPair {
    pub(crate) local: CodecKeys,
    pub(crate) remote: CodecKeys,
}

pub(crate) fn initial_pair(version: Version, dcid: &[u8], server: bool) -> Result<KeyPair, Error> {
    Ok(KeyPair {
        local: initial(version, dcid, server)?.keys()?.into(),
        remote: initial(version, dcid, !server)?.keys()?.into(),
    })
}

pub struct DirectionalKeys {
    pub(crate) header: aead::quic::HeaderProtectionKey,
    pub(crate) packet: PacketKey,
}

impl From<DirectionalKeys> for CodecKeys {
    fn from(keys: DirectionalKeys) -> Self {
        Self {
            header: Box::new(keys.header),
            packet: Box::new(keys.packet),
        }
    }
}

impl HeaderProtection for aead::quic::HeaderProtectionKey {
    fn encrypt_in_place(&self, sample: &[u8], first: &mut u8, pn: &mut [u8]) -> Result<(), Error> {
        header_mask(self, sample, first, pn, false)
    }

    fn decrypt_in_place(&self, sample: &[u8], first: &mut u8, pn: &mut [u8]) -> Result<(), Error> {
        header_mask(self, sample, first, pn, true)
    }

    fn sample_len(&self) -> usize {
        self.algorithm().sample_len()
    }
}

impl PacketProtection for PacketKey {
    fn encrypt_in_place(
        &self,
        pn: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; 16], Error> {
        self.seal(pn, header, payload)?
            .as_ref()
            .try_into()
            .map_err(|_| Error)
    }

    fn decrypt_in_place<'a>(
        &self,
        pn: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        self.open(pn, header, payload)
    }

    fn confidentiality_limit(&self) -> u64 {
        PacketKey::confidentiality_limit(self)
    }

    fn integrity_limit(&self) -> u64 {
        PacketKey::integrity_limit(self)
    }
}

/// Header protection operates only on the first byte and the encoded PN.
/// In particular, unmasking a short PN must not modify ciphertext bytes.
pub(crate) fn header_mask(
    key: &aead::quic::HeaderProtectionKey,
    sample: &[u8],
    first: &mut u8,
    pn: &mut [u8],
    decrypt: bool,
) -> Result<(), Error> {
    let mask = key.new_mask(sample).map_err(|_| Error)?;
    let bits = if *first & 0x80 != 0 { 0x0f } else { 0x1f };
    let unmasked = *first ^ (mask[0] & bits);
    let len = usize::from((if decrypt { unmasked } else { *first }) & 3) + 1;
    if pn.len() < len || pn.len() > 4 {
        return Err(Error);
    }
    *first = unmasked;
    for (byte, value) in pn[..len].iter_mut().zip(&mask[1..]) {
        *byte ^= value;
    }
    Ok(())
}

pub struct PacketKey {
    key: aead::LessSafeKey,
    iv: Zeroizing<[u8; 12]>,
    suite: Suite,
}

impl PacketKey {
    fn nonce(&self, number: u64) -> Result<aead::Nonce, Error> {
        if number > super::wire::MAX_VARINT {
            return Err(Error);
        }
        let mut nonce = *self.iv;
        for (byte, pn) in nonce[4..].iter_mut().zip(number.to_be_bytes()) {
            *byte ^= pn;
        }
        Ok(aead::Nonce::assume_unique_for_key(nonce))
    }

    pub fn seal(&self, number: u64, header: &[u8], data: &mut [u8]) -> Result<aead::Tag, Error> {
        self.key
            .seal_in_place_separate_tag(self.nonce(number)?, aead::Aad::from(header), data)
            .map_err(|_| Error)
    }

    pub fn open<'a>(
        &self,
        number: u64,
        header: &[u8],
        data: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        self.key
            .open_in_place(self.nonce(number)?, aead::Aad::from(header), data)
            .map(|plaintext| &*plaintext)
            .map_err(|_| Error)
    }

    pub fn confidentiality_limit(&self) -> u64 {
        match self.suite {
            Suite::ChaCha20 => u64::MAX,
            _ => 1 << 23,
        }
    }

    pub fn integrity_limit(&self) -> u64 {
        match self.suite {
            Suite::ChaCha20 => 1 << 36,
            _ => 1 << 52,
        }
    }

    #[cfg(test)]
    pub(crate) fn iv(&self) -> &[u8; 12] {
        &self.iv
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // RFC 9001/9369 Initial IVs; AEAD and HP answers independently
    // generated with HKDF-SHA256 and AES-GCM/AES-ECB for the same DCID.
    #[test]
    fn both_initial_directions_match_known_answers() {
        fn hex(s: &str) -> Vec<u8> {
            s.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
                .collect()
        }
        for (version, server, iv, protected, hp) in [
            (
                Version::V1,
                false,
                "fa044b2f42a3fd3b46fb255c",
                "d32f15ba7211967bc2a79ef812c0582a0e6ca945e10d5854e7237c62bb361307",
                "54812c2ced",
            ),
            (
                Version::V1,
                true,
                "0ac1493ca1905853b0bba03e",
                "75edd7486d50a0e22ff0763acbdb0257243241b5ee7fb4efd02a785006037549",
                "1523b4407a",
            ),
            (
                Version::V2,
                false,
                "91f73e2351d8fa91660e909f",
                "6894fc432dfbe3ffc75f2d0e32efb08e716bd5bc8da662bfd693bab41363a340",
                "8632f74e6f",
            ),
            (
                Version::V2,
                true,
                "dd13c276499c0249d3310652",
                "765aaa416143987012bcb38d4dfcd62ec6593b390204ab0f47d3dc74144a4d2f",
                "5d4ae398fa",
            ),
        ] {
            let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
            let keys = initial(version, &dcid, server).unwrap().keys().unwrap();
            assert_eq!(keys.packet.iv().as_slice(), hex(iv).as_slice());
            let header = [0xc3, 1, 2, 3, 0, 0, 0, 7];
            let mut bytes = b"independent keys".to_vec();
            let tag = keys.packet.seal(7, &header, &mut bytes).unwrap();
            bytes.extend_from_slice(tag.as_ref());
            assert_eq!(bytes, hex(protected));
            assert_eq!(
                keys.header.new_mask(&[7; 16]).unwrap().as_slice(),
                hex(hp).as_slice()
            );
        }
    }

    #[test]
    fn traffic_updates_change_packet_keys_and_reject_wrong_secret_length() {
        for version in [Version::V1, Version::V2] {
            for suite in [Suite::Aes128, Suite::Aes256, Suite::ChaCha20] {
                assert!(TrafficSecret::new(suite, version, &[1; 16]).is_err());
                let secret =
                    TrafficSecret::new(suite, version, &vec![7; suite.digest_len()]).unwrap();
                let original = secret.keys().unwrap();
                let next = secret.next_secret().unwrap().packet_key().unwrap();
                let header = [0x43, 1, 2, 3, 0, 0, 0, 7];
                let mut encrypted = b"key update".to_vec();
                let tag = next.seal(7, &header, &mut encrypted).unwrap();
                encrypted.extend_from_slice(tag.as_ref());
                let mut wrong = encrypted.clone();
                assert!(original.packet.open(7, &header, &mut wrong).is_err());
                assert_eq!(
                    next.open(7, &header, &mut encrypted).unwrap(),
                    b"key update"
                );
                assert!(next.seal(u64::MAX, &header, &mut []).is_err());
            }
        }
    }
}
