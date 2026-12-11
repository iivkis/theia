//! REALITY v1 admission candidate. The marker authenticates an exact TLS
//! ClientHello before normal TLS authentication. A backend must call seal
//! BEFORE the TLS transcript is committed; rewriting emitted TLS bytes
//! is not supported. No listener or client backend is enabled here.
#![forbid(unsafe_code)]

use crate::{config, descriptor::Scope, identity_tls::Branch};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::Mutex,
};
use zeroize::Zeroizing;

pub const MAX_HELLO: usize = 32 * 1024;
const RANDOM_START: usize = 6;
const RANDOM_END: usize = 38;
const WINDOW: u64 = 120;
const NONCE_LEN: usize = 12;
const DOMAIN: &[u8] = b"Theia/SmartReality/admission/v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Format,
    Scope,
    Crypto,
    Clock,
    Replay,
    Capacity,
    Storage,
    Indeterminate,
}

/// Connection-local admission input, derived exclusively from a verified
/// descriptor and independently provisioned secret. Debug must not print
/// either secret material or the admission field.
pub(crate) struct HandshakeAdmission {
    pub(crate) scope: Scope,
    pub(crate) public: [u8; 32],
    pub(crate) reference: String,
    branch: Branch,
    not_before: u64,
    not_after: u64,
    secret: std::sync::Arc<Secret>,
}

impl std::fmt::Debug for HandshakeAdmission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeAdmission")
            .field("branch", &self.branch)
            .finish_non_exhaustive()
    }
}

impl HandshakeAdmission {
    pub(crate) fn new(
        value: &crate::descriptor::Verified,
        branch: Branch,
        secret: std::sync::Arc<Secret>,
    ) -> Result<Self, crate::identity_tls::Error> {
        let now = crate::reference_health::unix_now().map_err(|_| crate::identity_tls::Error::Clock)?;
        value.check_time(now).map_err(|_| crate::identity_tls::Error::Descriptor)?;
        Self::for_reference(
            value,
            branch,
            secret,
            usize::from(value.descriptor().active_reference),
        )
    }

    pub(crate) fn for_reference(
        value: &crate::descriptor::Verified,
        branch: Branch,
        secret: std::sync::Arc<Secret>,
        index: usize,
    ) -> Result<Self, crate::identity_tls::Error> {
        let now = crate::reference_health::unix_now().map_err(|_| crate::identity_tls::Error::Clock)?;
        value.check_time(now).map_err(|_| crate::identity_tls::Error::Descriptor)?;
        let d = value.descriptor();
        let reference = d.references.get(index).ok_or(crate::identity_tls::Error::Descriptor)?;
        if branch == Branch::H3 && (!d.h3 || !reference.h3 || !value.effective_modes().h3) {
            return Err(crate::identity_tls::Error::Descriptor);
        }
        if branch == Branch::H2 && !value.effective_modes().h2 {
            return Err(crate::identity_tls::Error::Descriptor);
        }
        Ok(Self {
            scope: d.scope.clone(),
            public: value.signer(),
            reference: reference.server_name.clone(),
            branch,
            not_before: d.not_before,
            not_after: d.not_after,
            secret,
        })
    }

    #[cfg(any(feature = "server-runtime", feature = "client-runtime", test))]
    pub(crate) fn branch(&self) -> Branch {
        self.branch
    }

    fn now(&self) -> Result<u64, Error> {
        let now = crate::reference_health::unix_now().map_err(|_| Error::Clock)?;
        if now < self.not_before || now >= self.not_after {
            return Err(Error::Clock);
        }
        Ok(now)
    }

    fn context(&self) -> Context<'_> {
        Context {
            scope: &self.scope,
            identity: self.public,
            reference: &self.reference,
            branch: self.branch,
        }
    }

    /// Backend must pass the final, complete ClientHello before committing
    /// its transcript. This method never rewrites emitted bytes.
    pub(crate) fn before_transcript(&self, hello: &[u8]) -> Result<[u8; 32], Error> {
        if !(RANDOM_END..=MAX_HELLO).contains(&hello.len()) {
            return Err(Error::Format);
        }
        let mut candidate = hello.to_vec();
        seal(&self.secret, &self.context(), &mut candidate, self.now()?)?;
        candidate[RANDOM_START..RANDOM_END].try_into().map_err(|_| Error::Format)
    }

    /// The original handshake bytes and the same replay guard must be
    /// passed exactly once for each admission decision.
    pub(crate) fn verify(&self, guard: &ReplayGuard, hello: &[u8]) -> Result<(), Error> {
        guard.admit(&self.secret, &self.context(), hello, self.now()?)
    }

    /// BoringSSL's early certificate callback supplies the reassembled TLS
    /// ClientHello body, not the four-byte TLS handshake header. Restore only
    /// the canonical header; do not normalize or rewrite any body bytes.
    #[cfg(any(feature = "server-runtime", test))]
    pub(crate) fn verify_client_hello_body(&self, guard: &ReplayGuard, body: &[u8]) -> Result<(), Error> {
        if !(RANDOM_END - 4..=MAX_HELLO - 4).contains(&body.len()) {
            return Err(Error::Format);
        }
        let length = (body.len() as u32).to_be_bytes();
        let mut message = Vec::with_capacity(body.len() + 4);
        message.push(1);
        message.extend_from_slice(&length[1..]);
        message.extend_from_slice(body);
        self.verify(guard, &message)
    }
}

struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < count {
            return Err(Error::Format);
        }
        let (head, tail) = self.0.split_at(count);
        self.0 = tail;
        Ok(head)
    }
    fn u8(&mut self) -> Result<usize, Error> {
        Ok(usize::from(self.take(1)?[0]))
    }
    fn u16(&mut self) -> Result<usize, Error> {
        let raw = self.take(2)?;
        Ok(usize::from(u16::from_be_bytes([raw[0], raw[1]])))
    }
    fn vector8(&mut self) -> Result<&'a [u8], Error> {
        let size = self.u8()?;
        self.take(size)
    }
    fn vector16(&mut self) -> Result<&'a [u8], Error> {
        let size = self.u16()?;
        self.take(size)
    }
    fn finish(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Format)
        }
    }
}

fn alpn(branch: Branch) -> &'static [u8] {
    match branch {
        Branch::H2 => b"h2",
        Branch::H3 => b"h3",
    }
}

/// Inspect the complete first TLS handshake message, not TLS records or
/// QUIC packets. The transport adapter is responsible for bounded reassembly.
fn validate_hello(hello: &[u8], name: &str, branch: Branch) -> Result<(), Error> {
    if hello.len() < RANDOM_END
        || hello.len() > MAX_HELLO
        || hello[0] != 1
        || ((usize::from(hello[1]) << 16) | (usize::from(hello[2]) << 8) | usize::from(hello[3]))
            != hello.len() - 4
        || !config::valid_dns(name)
    {
        return Err(Error::Format);
    }
    let mut c = Cursor(&hello[4..]);
    if c.take(2)? != [3, 3] {
        return Err(Error::Format);
    }
    c.take(32)?;
    let session = c.vector8()?;
    if session.len() > 32 || (branch == Branch::H3 && !session.is_empty()) {
        return Err(Error::Format);
    }
    let suites = c.vector16()?;
    if suites.is_empty() || suites.len() % 2 != 0 || c.vector8()? != [0] {
        return Err(Error::Format);
    }
    let mut extensions = Cursor(c.vector16()?);
    c.finish()?;
    let mut types = HashSet::new();
    let (mut sni, mut protocol, mut tls13, mut x25519) = (false, false, false, false);
    while !extensions.0.is_empty() {
        let kind = extensions.u16()?;
        let data = extensions.vector16()?;
        if !types.insert(kind) {
            return Err(Error::Format);
        }
        let mut field = Cursor(data);
        match kind {
            0 => {
                let mut names = Cursor(field.vector16()?);
                field.finish()?;
                if names.u8()? != 0 || names.vector16()? != name.as_bytes() {
                    return Err(Error::Scope);
                }
                names.finish()?;
                sni = true;
            }
            16 => {
                let mut protocols = Cursor(field.vector16()?);
                field.finish()?;
                while !protocols.0.is_empty() {
                    let value = protocols.vector8()?;
                    if value.is_empty() {
                        return Err(Error::Format);
                    }
                    protocol |= value == alpn(branch);
                }
            }
            43 => {
                let versions = field.vector8()?;
                field.finish()?;
                if versions.is_empty() || versions.len() % 2 != 0 {
                    return Err(Error::Format);
                }
                tls13 = versions.as_chunks::<2>().0.contains(&[3, 4]);
            }
            51 => {
                let mut shares = Cursor(field.vector16()?);
                field.finish()?;
                let mut groups = HashSet::new();
                while !shares.0.is_empty() {
                    let group = shares.u16()?;
                    let public = shares.vector16()?;
                    if public.is_empty() || !groups.insert(group) {
                        return Err(Error::Format);
                    }
                    if group == 29 {
                        if public.len() != 32 || public.iter().all(|byte| *byte == 0) {
                            return Err(Error::Format);
                        }
                        x25519 = true;
                    }
                }
            }
            // PSK and early_data forbidden for this contract.
            41 | 42 => return Err(Error::Format),
            _ => {}
        }
    }
    if sni && protocol && tls13 && x25519 {
        Ok(())
    } else {
        Err(Error::Format)
    }
}

/// Dedicated per-inbound random secret, independently provisioned.
/// Possession grants handshake admission only; the pinned identity and
/// per-tunnel bearer/grants still apply. No key material in Debug/logs.
pub struct Secret(Zeroizing<[u8; 32]>);
impl Secret {
    pub fn generate() -> Result<Self, Error> {
        let mut bytes = Zeroizing::new([0; 32]);
        SystemRandom::new()
            .fill(bytes.as_mut())
            .map_err(|_| Error::Crypto)?;
        Self::new(*bytes)
    }
    pub fn new(bytes: [u8; 32]) -> Result<Self, Error> {
        if bytes == [0; 32] {
            return Err(Error::Crypto);
        }
        Ok(Self(Zeroizing::new(bytes)))
    }
    /// The same independent inbound secret is used for both transport
    /// branches and both signers during planned overlap. It is not a TLS
    /// private key or bearer. Never put it in a public descriptor or logs.
    pub fn save_new(&self, scope: &Scope, path: &Path) -> Result<(), Error> {
        if !config::valid_id(&scope.inbound)
            || !config::valid_remote(&scope.endpoint)
            || !crate::bounded_input::explicit_file_path(path)
        {
            return Err(Error::Scope);
        }
        let raw = self.encode(scope);
        config::guarded_trust_write(path, &raw, None).map_err(|error| match error {
            config::WriteFailure::BeforeReplace(_) => Error::Storage,
            config::WriteFailure::AfterReplace(_) => Error::Indeterminate,
        })
    }

    /// Confidential key issuance only; never include in public descriptors.
    pub(crate) fn invitation_key(&self) -> Zeroizing<[u8; 32]> {
        self.0.clone()
    }

    fn encode(&self, scope: &Scope) -> Zeroizing<String> {
        let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(&self.0[..]));
        Zeroizing::new(format!(
            "THEIA-ADMISSION-V1\n{}\n{}\n{}\n",
            scope.inbound,
            scope.endpoint,
            encoded.as_str()
        ))
    }

    /// Copy the already validated private input into a new protected file
    /// owned by this enrollment transaction. The source is never modified.
    pub(crate) fn stage_for_profile(
        &self,
        scope: &Scope,
        profile: &Path,
    ) -> Result<crate::client_import::PrivateBearer, Error> {
        let raw = self.encode(scope);
        crate::client_import::PrivateBearer::create_payload(
            profile,
            "admission",
            "key",
            raw.as_bytes(),
        )
        .map_err(|_| Error::Storage)
    }

    pub fn load(scope: &Scope, path: &Path) -> Result<Self, Error> {
        if !config::valid_id(&scope.inbound)
            || !config::valid_remote(&scope.endpoint)
            || !crate::bounded_input::explicit_file_path(path)
        {
            return Err(Error::Scope);
        }
        let raw = crate::bounded_input::read(path, 4096, true, true).map_err(|_| Error::Storage)?;
        let text = std::str::from_utf8(&raw).map_err(|_| Error::Format)?;
        let mut lines = text.split('\n');
        if lines.next() != Some("THEIA-ADMISSION-V1")
            || lines.next() != Some(scope.inbound.as_str())
            || lines.next() != Some(scope.endpoint.as_str())
        {
            return Err(Error::Scope);
        }
        let encoded = lines.next().ok_or(Error::Format)?;
        if encoded.len() != 43 || lines.next() != Some("") || lines.next().is_some() {
            return Err(Error::Format);
        }
        let mut secret = Zeroizing::new([0; 32]);
        // Base64 may require a slightly larger output buffer for decode_slice.
        let mut decoded = Zeroizing::new([0; 33]);
        let count = URL_SAFE_NO_PAD
            .decode_slice(encoded, decoded.as_mut())
            .map_err(|_| Error::Format)?;
        if count != 32 {
            return Err(Error::Format);
        }
        secret.copy_from_slice(&decoded[..count]);
        let canonical = Zeroizing::new(URL_SAFE_NO_PAD.encode(secret.as_ref()));
        if canonical.as_str() != encoded {
            return Err(Error::Format);
        }
        Self::new(*secret)
    }

    /// Private bundle integrity commitment, never shown in CLI/TUI output.
    /// The input is a full-entropy 256-bit secret, not a password.
    pub(crate) fn commitment(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(b"Theia/provision/admission-integrity/v1\0");
        hash.update(&self.0[..]);
        hash.finalize().into()
    }

    fn key(&self) -> Result<LessSafeKey, Error> {
        UnboundKey::new(&aead::CHACHA20_POLY1305, self.0.as_ref())
            .map(LessSafeKey::new)
            .map_err(|_| Error::Crypto)
    }
}

pub struct Context<'a> {
    pub scope: &'a Scope,
    pub identity: [u8; 32],
    pub reference: &'a str,
    pub branch: Branch,
}

impl Context<'_> {
    fn aad(&self, hello: &[u8]) -> Result<Vec<u8>, Error> {
        if !config::valid_id(&self.scope.inbound)
            || !config::valid_remote(&self.scope.endpoint)
            || self.identity == [0; 32]
        {
            return Err(Error::Scope);
        }
        validate_hello(hello, self.reference, self.branch)?;
        let mut aad = Vec::with_capacity(DOMAIN.len() + 32 + hello.len() + 512);
        aad.extend_from_slice(DOMAIN);
        for field in [
            self.scope.inbound.as_bytes(),
            self.scope.endpoint.as_bytes(),
            self.identity.as_slice(),
            self.reference.as_bytes(),
            alpn(self.branch),
        ] {
            let len = u16::try_from(field.len()).map_err(|_| Error::Scope)?;
            aad.extend_from_slice(&len.to_be_bytes());
            aad.extend_from_slice(field);
        }
        aad.extend_from_slice(&hello[..RANDOM_START]);
        aad.extend_from_slice(&[0; 32]);
        aad.extend_from_slice(&hello[RANDOM_END..]);
        Ok(aad)
    }
}

/// Seal before transcript hashing. Wire field: random 96-bit nonce,
/// AEAD ciphertext of a 32-bit Unix timestamp, 128-bit authentication tag.
/// The timestamp is encrypted; both transports share the same field layout.
/// The entire remaining ClientHello (including the ephemeral key share),
/// scope, signer, reference and branch are authenticated associated data.
pub fn seal(
    secret: &Secret,
    context: &Context<'_>,
    hello: &mut [u8],
    now: u64,
) -> Result<(), Error> {
    let timestamp = u32::try_from(now).map_err(|_| Error::Clock)?;
    let aad = context.aad(hello)?;
    let mut nonce = [0; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| Error::Crypto)?;
    let mut payload = timestamp.to_be_bytes();
    let tag = secret
        .key()?
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut payload,
        )
        .map_err(|_| Error::Crypto)?;
    let random = &mut hello[RANDOM_START..RANDOM_END];
    random[..NONCE_LEN].copy_from_slice(&nonce);
    random[NONCE_LEN..NONCE_LEN + payload.len()].copy_from_slice(&payload);
    random[NONCE_LEN + payload.len()..].copy_from_slice(tag.as_ref());
    Ok(())
}

struct ReplayState {
    seen: HashMap<[u8; NONCE_LEN], u64>,
    clock_floor: u64,
}

/// One guard per admission secret, shared by TCP and QUIC and all
/// concurrent accept tasks. Never evict a still-live nonce to make room.
/// With no durable replay journal, a newly started process rejects all
/// timestamps that could have been accepted before its startup, including
/// the future-skew allowance. This intentionally trades availability for
/// restart replay safety until a durable journal is designed.
pub struct ReplayGuard {
    capacity: usize,
    startup_cutoff: u64,
    state: Mutex<ReplayState>,
}

impl ReplayGuard {
    pub fn new(capacity: usize, started_at: u64) -> Result<Self, Error> {
        if !(1..=65536).contains(&capacity) {
            return Err(Error::Capacity);
        }
        Ok(Self {
            capacity,
            startup_cutoff: started_at.checked_add(WINDOW).ok_or(Error::Clock)?,
            state: Mutex::new(ReplayState {
                seen: HashMap::new(),
                clock_floor: started_at,
            }),
        })
    }

    pub fn admit(
        &self,
        secret: &Secret,
        context: &Context<'_>,
        hello: &[u8],
        now: u64,
    ) -> Result<(), Error> {
        let aad = context.aad(hello)?;
        let random = &hello[RANDOM_START..RANDOM_END];
        let nonce: [u8; NONCE_LEN] = random[..NONCE_LEN].try_into().map_err(|_| Error::Format)?;
        let mut payload = Zeroizing::new([0; 20]);
        payload.copy_from_slice(&random[NONCE_LEN..]);
        let plain = secret
            .key()?
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                payload.as_mut(),
            )
            .map_err(|_| Error::Crypto)?;
        let timestamp = u64::from(u32::from_be_bytes(
            plain.try_into().map_err(|_| Error::Format)?,
        ));
        if timestamp <= self.startup_cutoff || timestamp.abs_diff(now) > WINDOW {
            return Err(Error::Clock);
        }
        let mut state = self.state.lock().map_err(|_| Error::Replay)?;
        if now < state.clock_floor {
            return Err(Error::Clock);
        }
        state.clock_floor = now;
        state.seen.retain(|_, expiry| *expiry >= now);
        if state.seen.contains_key(&nonce) {
            return Err(Error::Replay);
        }
        if state.seen.len() == self.capacity {
            return Err(Error::Capacity);
        }
        state.seen.insert(nonce, timestamp.saturating_add(WINDOW));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector(bytes: &mut Vec<u8>, value: &[u8]) {
        bytes.extend_from_slice(&(value.len() as u16).to_be_bytes());
        bytes.extend_from_slice(value);
    }
    fn extension(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) {
        bytes.extend_from_slice(&kind.to_be_bytes());
        vector(bytes, value);
    }
    fn hello(name: &str, branch: Branch) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0; 32]);
        body.push(0);
        vector(&mut body, &[0x13, 1]);
        body.extend_from_slice(&[1, 0]);
        let mut extensions = Vec::new();
        let mut entry = vec![0];
        vector(&mut entry, name.as_bytes());
        let mut list = Vec::new();
        vector(&mut list, &entry);
        extension(&mut extensions, 0, &list);
        let mut protocols = Vec::new();
        let mut protocol = vec![2];
        protocol.extend_from_slice(alpn(branch));
        vector(&mut protocols, &protocol);
        extension(&mut extensions, 16, &protocols);
        extension(&mut extensions, 43, &[2, 3, 4]);
        let mut share = vec![0, 29];
        vector(&mut share, &[7; 32]);
        let mut shares = Vec::new();
        vector(&mut shares, &share);
        extension(&mut extensions, 51, &shares);
        vector(&mut body, &extensions);
        let mut result = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
        result.extend_from_slice(&body);
        result
    }
    fn scope() -> Scope {
        Scope {
            inbound: "edge".into(),
            endpoint: "edge.example.org:443".into(),
        }
    }
    #[test]
    fn scope_bound_admission_material_is_create_only_and_private() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "theia-admission-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let path = dir.join("admission.key");
        let scope = scope();
        let secret = Secret::generate().unwrap();
        secret.save_new(&scope, &path).unwrap();
        let original = std::fs::read(&path).unwrap();
        assert!(Secret::generate().unwrap().save_new(&scope, &path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        let wrong = Scope {
            inbound: "other".into(),
            endpoint: scope.endpoint.clone(),
        };
        assert!(Secret::load(&wrong, &path).is_err());
        let restored = Secret::load(&scope, &path).unwrap();
        let context = Context {
            scope: &scope,
            identity: [3; 32],
            reference: "ref.example.org",
            branch: Branch::H3,
        };
        let mut message = hello(context.reference, context.branch);
        seal(&restored, &context, &mut message, 2000).unwrap();
        let guard = ReplayGuard::new(4, 1000).unwrap();
        guard.admit(&secret, &context, &message, 2000).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(Secret::load(&scope, &path).is_err());
        }
    }

    #[test]
    fn common_pre_transcript_contract_preserves_input_and_checks_expiry_and_replay() {
        let now = crate::reference_health::unix_now().unwrap();
        for branch in [Branch::H2, Branch::H3] {
            let mut input = HandshakeAdmission {
                scope: scope(),
                public: [3; 32],
                reference: "ref.example.org".into(),
                branch,
                not_before: now - 60,
                not_after: now + 60,
                secret: std::sync::Arc::new(Secret::new([4; 32]).unwrap()),
            };
            let original = hello(&input.reference, branch);
            let mut wire = original.clone();
            let marker = input.before_transcript(&original).unwrap();
            wire[RANDOM_START..RANDOM_END].copy_from_slice(&marker);
            assert_eq!(original[..RANDOM_START], wire[..RANDOM_START]);
            assert_eq!(original[RANDOM_END..], wire[RANDOM_END..]);
            assert_eq!(original, hello(&input.reference, branch));
            let guard = ReplayGuard::new(4, now - 1000).unwrap();
            let mut changed = wire.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert!(input.verify(&guard, &changed).is_err());
            assert_eq!(input.verify(&guard, &wire), Ok(()));
            assert_eq!(input.verify(&guard, &wire), Err(Error::Replay));

            // Independently initialized TLS-boundary replay window checks
            // exactly the same bytes as the routing admission.
            let tls_guard = ReplayGuard::new(4, now - 1000).unwrap();
            assert!(input.verify_client_hello_body(&tls_guard, &changed[4..]).is_err());
            assert!(input.verify_client_hello_body(&tls_guard, &wire).is_err());
            assert!(input.verify_client_hello_body(&tls_guard, &[]).is_err());
            assert!(input.verify_client_hello_body(&tls_guard, &vec![0; MAX_HELLO]).is_err());
            assert_eq!(input.verify_client_hello_body(&tls_guard, &wire[4..]), Ok(()));
            assert_eq!(input.verify_client_hello_body(&tls_guard, &wire[4..]), Err(Error::Replay));
            assert_eq!(input.before_transcript(&vec![0; MAX_HELLO + 1]), Err(Error::Format));
            input.not_after = now;
            assert_eq!(input.before_transcript(&original), Err(Error::Clock));
            assert_eq!(input.verify(&guard, &wire), Err(Error::Clock));
        }
    }

    /// Exercise the real early-certificate callback with an independently
    /// implemented TLS handshake. Retain the Rustls producer as an independent
    /// reference while the native client has its own end-to-end regressions.
    #[cfg(feature = "server-runtime")]
    #[tokio::test]
    async fn boringssl_reality_server_checks_actual_tls_client_hello() {
        use std::{sync::Arc, time::Duration};
        use tokio::{net::{TcpListener, TcpStream}, time::timeout};
        use tokio_rustls::TlsConnector;
        let identity = crate::identity_tls::Identity::generate(scope()).unwrap();
        let now = crate::reference_health::unix_now().unwrap();
        let name = "ref.example.org";
        let input = |secret| HandshakeAdmission {
            scope: scope(),
            public: identity.public_key(),
            reference: name.to_owned(),
            branch: Branch::H2,
            not_before: now - 60,
            not_after: now + 60,
            secret,
        };
        let secret = Arc::new(Secret::new([4; 32]).unwrap());
        let guard = Arc::new(ReplayGuard::new(16, now - 1000).unwrap());
        let server = crate::identity_tls::checked_boring_server(
            &identity, input(secret.clone()), guard,
        ).unwrap();
        for (marker_secret, accepted) in [
            (None, false),
            (Some(Arc::new(Secret::new([5; 32]).unwrap())), false),
            (Some(secret.clone()), true),
        ] {
            let mut client = crate::identity_tls::client_tls(
                &scope(), identity.public_key(), Branch::H2,
            ).unwrap();
            client.client_hello_random = marker_secret.map(|secret| {
                Arc::new(input(secret)) as Arc<dyn rustls::client::ClientHelloRandom>
            });
            let connector = TlsConnector::from(Arc::new(client));
            let acceptor = server.certificate_at(time::OffsetDateTime::now_utc()).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let peer = listener.local_addr().unwrap();
            let (client, server_result) = timeout(Duration::from_secs(5), async {
                tokio::join!(
                    async { connector.connect(name.try_into().unwrap(), TcpStream::connect(peer).await.unwrap()).await },
                    async { acceptor.accept(listener.accept().await.unwrap().0).await },
                )
            }).await.unwrap();
            if accepted {
                let client = client.unwrap();
                let server = server_result.unwrap();
                let client_key = client.get_ref().1.export_keying_material(
                    [0; 32], crate::channel_binding::LABEL, Some(crate::channel_binding::H2),
                ).unwrap();
                let server_key = crate::net::boringssl::exporter(
                    server.ssl(), crate::transport_policy::Carrier::H2,
                ).unwrap();
                assert_eq!(&client_key[..], &server_key[..]);
            } else {
                assert!(client.is_err());
                assert!(server_result.is_err());
            }
        }
    }

    #[cfg(feature = "server-runtime")]
    #[tokio::test]
    async fn boringssl_reality_native_quic_accepts_rustls_client_v1_and_v2() {
        use crate::quic_core::{handshake_udp, listener::Listener, wire::Version};
        use std::{sync::Arc, time::Duration};
        use tokio::{net::UdpSocket, time::timeout};
        let identity = crate::identity_tls::Identity::generate(scope()).unwrap();
        let name = "ref.example.org";
        let now = crate::reference_health::unix_now().unwrap();
        let secret = Arc::new(Secret::new([4; 32]).unwrap());
        let input = || HandshakeAdmission {
            scope: scope(),
            public: identity.public_key(),
            reference: name.to_owned(),
            branch: Branch::H3,
            not_before: now - 60,
            not_after: now + 60,
            secret: secret.clone(),
        };
        let guard = Arc::new(ReplayGuard::new(16, now - 1000).unwrap());
        let server = crate::identity_tls::checked_boring_server(&identity, input(), guard).unwrap();
        for version in [Version::V1, Version::V2] {
            let mut client = crate::identity_tls::client_tls(
                &scope(), identity.public_key(), Branch::H3,
            ).unwrap();
            client.client_hello_random = Some(Arc::new(input()));
            let cache = server.clone();
            let config = handshake_udp::Config::Boring {
                server: true,
                factory: Arc::new(move || cache.certificate_at(time::OffsetDateTime::now_utc())
                    .map_err(|_| ())?.ssl().map_err(|_| ())),
            };
            let mut listener = Listener::new(UdpSocket::bind("127.0.0.1:0").await.unwrap(), 2).unwrap();
            let addr = listener.local_addr();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (client, server) = timeout(Duration::from_secs(15), async {
                tokio::join!(
                    handshake_udp::connect(socket, addr, version, Arc::new(client), name.try_into().unwrap()),
                    async { handshake_udp::accept_config(
                        listener.accept().await.unwrap(), config, handshake_udp::Congestion::Bbr,
                    ).await },
                )
            }).await.unwrap();
            let mut client = client.unwrap();
            let mut server = server.unwrap();
            assert_eq!(&client.take_channel_binding().unwrap()[..], &server.take_channel_binding().unwrap()[..]);
        }
    }

    #[cfg(feature = "server-runtime")]
    #[tokio::test]
    async fn native_boringssl_reality_h2_requires_admission_and_agrees_on_exporter() {
        use std::{sync::Arc, time::Duration};
        use tokio::{net::{TcpListener, TcpStream}, time::timeout};
        use crate::{h2_btls::Client, net::boringssl, transport_policy::Carrier};
        let identity = crate::identity_tls::Identity::generate(scope()).unwrap();
        let now = crate::reference_health::unix_now().unwrap();
        let name = "ref.example.org";
        let input = |secret, not_after| HandshakeAdmission {
            scope: scope(),
            public: identity.public_key(),
            reference: name.to_owned(),
            branch: Branch::H2,
            not_before: now - 60,
            not_after,
            secret,
        };
        let secret = Arc::new(Secret::new([4; 32]).unwrap());
        let guard = Arc::new(ReplayGuard::new(32, now - 1000).unwrap());
        let server = crate::identity_tls::checked_boring_server(
            &identity, input(secret.clone(), now + 60), guard,
        ).unwrap();
        let trust = crate::identity_tls::boring_trust(&scope(), identity.public_key(), Branch::H2).unwrap();
        for (client, accepted) in [
            (Client::from_trust(name, &trust).unwrap(), false),
            (Client::for_admission(Arc::new(input(Arc::new(Secret::new([5; 32]).unwrap()), now + 60))).unwrap(), false),
            (Client::for_admission(Arc::new(input(secret.clone(), now))).unwrap(), false),
            (Client::for_admission(Arc::new(input(secret.clone(), now + 60))).unwrap(), true),
            (Client::for_admission(Arc::new(input(secret.clone(), now + 60))).unwrap(), true),
        ] {
            let acceptor = server.certificate_at(time::OffsetDateTime::now_utc()).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let peer = listener.local_addr().unwrap();
            let (client, server_result) = timeout(Duration::from_secs(5), async {
                tokio::join!(
                    async { client.connect(TcpStream::connect(peer).await.unwrap()).await },
                    async { acceptor.accept(listener.accept().await.unwrap().0).await },
                )
            }).await.unwrap();
            if accepted {
                let client = client.unwrap();
                let server = server_result.unwrap();
                assert_eq!(
                    &boringssl::exporter(client.ssl(), Carrier::H2).unwrap()[..],
                    &boringssl::exporter(server.ssl(), Carrier::H2).unwrap()[..],
                );
            } else {
                assert!(client.is_err());
                assert!(server_result.is_err());
            }
        }
    }

    #[cfg(feature = "server-runtime")]
    #[tokio::test]
    async fn native_boringssl_reality_quic_v1_v2_agree_on_exporter() {
        use crate::quic_core::{handshake_udp, listener::Listener, negotiation::VersionPolicy, scope::NetworkScope, wire::Version};
        use std::{sync::Arc, time::Duration};
        use tokio::{net::UdpSocket, time::timeout};
        let identity = crate::identity_tls::Identity::generate(scope()).unwrap();
        let now = crate::reference_health::unix_now().unwrap();
        let secret = Arc::new(Secret::new([4; 32]).unwrap());
        let input = || HandshakeAdmission {
            scope: scope(),
            public: identity.public_key(),
            reference: "ref.example.org".into(),
            branch: Branch::H3,
            not_before: now - 60,
            not_after: now + 60,
            secret: secret.clone(),
        };
        let guard = Arc::new(ReplayGuard::new(16, now - 1000).unwrap());
        let server = crate::identity_tls::checked_boring_server(&identity, input(), guard).unwrap();
        for version in [Version::V1, Version::V2] {
            let client = crate::h2_btls::Client::for_admission(Arc::new(input())).unwrap();
            let cc = handshake_udp::Config::Boring {
                server: false,
                factory: Arc::new(move || client.ssl().map_err(|_| ())),
            };
            let cache = server.clone();
            let sc = handshake_udp::Config::Boring {
                server: true,
                factory: Arc::new(move || cache.certificate_at(time::OffsetDateTime::now_utc())
                    .map_err(|_| ())?.ssl().map_err(|_| ())),
            };
            let mut listener = Listener::new(UdpSocket::bind("127.0.0.1:0").await.unwrap(), 2).unwrap();
            let addr = listener.local_addr();
            let (client, server) = timeout(Duration::from_secs(15), async {
                tokio::join!(
                    handshake_udp::connect_config_scoped(
                        "127.0.0.1:0".parse().unwrap(), addr,
                        VersionPolicy::exact(version), cc, NetworkScope::loopback(),
                    ),
                    async { handshake_udp::accept_config(
                        listener.accept().await.unwrap(), sc, handshake_udp::Congestion::Bbr,
                    ).await },
                )
            }).await.unwrap();
            let (negotiated, mut client) = client.unwrap();
            assert_eq!(negotiated, version);
            let mut server = server.unwrap();
            assert_eq!(&client.take_channel_binding().unwrap()[..], &server.take_channel_binding().unwrap()[..]);
        }
    }

    #[test]
    fn admission_is_scope_branch_and_exact_hello_bound_and_one_use() {
        let scope = scope();
        let context = Context {
            scope: &scope,
            identity: [3; 32],
            reference: "ref.example.org",
            branch: Branch::H2,
        };
        let secret = Secret::new([4; 32]).unwrap();
        let mut message = hello(context.reference, context.branch);
        let now = 2000;
        seal(&secret, &context, &mut message, now).unwrap();
        let guard = ReplayGuard::new(2, 1000).unwrap();
        let wrong = Secret::new([5; 32]).unwrap();
        assert!(guard.admit(&wrong, &context, &message, now).is_err());
        let mut changed = message.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(guard.admit(&secret, &context, &changed, now).is_err());
        let foreign = Context {
            identity: [8; 32],
            ..context
        };
        assert!(guard.admit(&secret, &foreign, &message, now).is_err());
        let h3 = Context {
            branch: Branch::H3,
            ..context
        };
        assert!(guard.admit(&secret, &h3, &message, now).is_err());
        assert_eq!(guard.admit(&secret, &context, &message, now), Ok(()));
        assert_eq!(
            guard.admit(&secret, &context, &message, now),
            Err(Error::Replay)
        );
        let restarted = ReplayGuard::new(2, now).unwrap();
        assert_eq!(
            restarted.admit(&secret, &context, &message, now),
            Err(Error::Clock)
        );
    }
    #[test]
    fn cache_never_evicts_live_entries_and_time_window_is_bounded() {
        let scope = scope();
        let context = Context {
            scope: &scope,
            identity: [3; 32],
            reference: "ref.example.org",
            branch: Branch::H3,
        };
        let secret = Secret::new([4; 32]).unwrap();
        let guard = ReplayGuard::new(1, 1000).unwrap();
        let mut first = hello(context.reference, context.branch);
        let mut second = first.clone();
        seal(&secret, &context, &mut first, 2000).unwrap();
        seal(&secret, &context, &mut second, 2001).unwrap();
        assert_eq!(guard.admit(&secret, &context, &first, 2000), Ok(()));
        assert_eq!(
            guard.admit(&secret, &context, &second, 2001),
            Err(Error::Capacity)
        );
        assert_eq!(
            guard.admit(&secret, &context, &first, 2001),
            Err(Error::Replay)
        );
        assert_eq!(guard.admit(&secret, &context, &second, 2121), Ok(()));
        assert_eq!(
            guard.admit(&secret, &context, &second, 2122),
            Err(Error::Clock)
        );
        assert!(guard.admit(&secret, &context, &second, 2119).is_err());
    }
    #[test]
    fn malformed_hello_and_wrong_reference_are_refused() {
        let scope = scope();
        let context = Context {
            scope: &scope,
            identity: [3; 32],
            reference: "ref.example.org",
            branch: Branch::H2,
        };
        let secret = Secret::new([4; 32]).unwrap();
        let mut wrong = hello("other.example.org", Branch::H2);
        assert!(seal(&secret, &context, &mut wrong, 2000).is_err());
        let valid = hello(context.reference, Branch::H2);
        for end in 0..valid.len() {
            let mut truncated = valid[..end].to_vec();
            assert!(seal(&secret, &context, &mut truncated, 2000).is_err());
        }
    }
}
