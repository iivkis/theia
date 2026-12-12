//! Candidate independent identity-authenticated TLS, using a pinned Ed25519
//! trust anchor and ordinary WebPKI path/hostname/CertificateVerify/Finished.
//!
//! No public CA is trusted for this mode, no external certificate is copied,
//! no custom verifier bypasses TLS, and no native listener is activated here.
//! This is the authenticated TLS part of REALITY, NOT a ClientHello admission
//! adapter or an implementation of REALITY network behavior.
#![forbid(unsafe_code)]

use crate::{
    config::{self, WriteFailure},
    descriptor::{self, Descriptor, Scope},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyUsagePurpose, PKCS_ED25519,
};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair as _},
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, TrustAnchor};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    path::Path,
    sync::{Arc, Mutex},
};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

const KEY_FILE_MAX: u64 = 4096;
const KEY_FILE_PREFIX: &str = "theia-identity-v1";
const CA_NAME_PREFIX: &str = "Theia v1 ";
const SCOPE_DOMAIN: &[u8] = b"Theia/identity-tls/issuer/v1\0";
const LEAF_LIFETIME: i64 = 3600;
const LEAF_RENEWAL: i64 = LEAF_LIFETIME / 2;
const CLOCK_SKEW: i64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Scope,
    Key,
    Clock,
    Certificate,
    Tls,
    Descriptor,
    Storage,
    Indeterminate,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Scope => "identity scope or DNS name rejected",
            Self::Key => "invalid independent identity key",
            Self::Clock => "invalid certificate validity clock",
            Self::Certificate => "independent identity certificate generation failed",
            Self::Tls => "independent identity TLS configuration failed",
            Self::Descriptor => "identity descriptor signature refused",
            Self::Storage => "identity key storage refused",
            Self::Indeterminate => "identity key publication uncertain; inspect before retry",
        })
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Branch {
    H2,
    H3,
}

impl Branch {
    pub(crate) fn carrier(self) -> crate::transport_policy::Carrier {
        match self {
            Self::H2 => crate::transport_policy::Carrier::H2,
            Self::H3 => crate::transport_policy::Carrier::H3,
        }
    }
}

fn valid_scope(scope: &Scope) -> bool {
    config::valid_id(&scope.inbound) && config::valid_remote(&scope.endpoint)
}

fn issuer_name(scope: &Scope, branch: Branch) -> Result<String, Error> {
    if !valid_scope(scope) {
        return Err(Error::Scope);
    }
    let mut hash = Sha256::new();
    hash.update(SCOPE_DOMAIN);
    hash.update(scope.inbound.as_bytes());
    hash.update([0]);
    hash.update(scope.endpoint.as_bytes());
    hash.update([0]);
    hash.update(branch.carrier().alpn());
    Ok(format!(
        "{CA_NAME_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(hash.finalize())
    ))
}

/// The fixed single-CN DistinguishedName has a bounded, canonical DER
/// encoding. WebPKI anchors store the sequence VALUE, not its outer tag.
/// This is ordinary X.509 metadata, not a TLS transcript signature format.
fn subject_value(name: &str) -> Result<Vec<u8>, Error> {
    if name.len() > 64 || !name.is_ascii() {
        return Err(Error::Scope);
    }
    let len = u8::try_from(name.len()).map_err(|_| Error::Scope)?;
    let mut bytes = vec![
        0x31,
        len + 9,
        0x30,
        len + 7,
        0x06,
        0x03,
        0x55,
        0x04,
        0x03,
        0x0c,
        len,
    ];
    bytes.extend_from_slice(name.as_bytes());
    Ok(bytes)
}

/// RFC 8410 Ed25519 SubjectPublicKeyInfo sequence value. Parameters are
/// absent, and the bit string has zero unused bits.
fn spki_value(key: [u8; 32]) -> Result<Vec<u8>, Error> {
    if key == [0; 32] {
        return Err(Error::Key);
    }
    let mut bytes = vec![0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    bytes.extend_from_slice(&key);
    Ok(bytes)
}

fn pinned_anchor(
    scope: &Scope,
    public: [u8; 32],
    branch: Branch,
) -> Result<TrustAnchor<'static>, Error> {
    let subject = subject_value(&issuer_name(scope, branch)?)?;
    let spki = spki_value(public)?;
    Ok(TrustAnchor {
        subject: subject.into(),
        subject_public_key_info: spki.into(),
        name_constraints: None,
    })
}

#[cfg(any(feature = "client-runtime", test))]
pub(crate) fn boring_trust(
    scope: &Scope,
    public: [u8; 32],
    branch: Branch,
) -> Result<crate::own_tls::Trust, Error> {
    Ok(crate::own_tls::Trust::Roots(
        crate::pki::TrustRoots::from_anchors(vec![pinned_anchor(scope, public, branch)?]),
    ))
}

#[cfg(any(feature = "client-runtime", test))]
pub(crate) fn boring_admitted_client(
    value: &descriptor::Verified,
    branch: Branch,
    secret: Arc<crate::reality_admission::Secret>,
) -> Result<crate::h2_btls::Client, Error> {
    let input = Arc::new(HandshakeAdmission::new(value, branch, secret)?);
    crate::h2_btls::Client::for_admission(input).map_err(|_| Error::Tls)
}

fn dn(name: String) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    dn
}

/// One dedicated identity per exact inbound scope; private key is never
/// displayed or accepted from an invitation. The file is create-only.
pub struct Identity {
    scope: Scope,
    pkcs8: Zeroizing<Vec<u8>>,
    public: [u8; 32],
}

impl Identity {
    fn from_key(scope: Scope, pkcs8: Zeroizing<Vec<u8>>) -> Result<Self, Error> {
        if !valid_scope(&scope) {
            return Err(Error::Scope);
        }
        let pair = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| Error::Key)?;
        let public = pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| Error::Key)?;
        Ok(Self {
            scope,
            pkcs8,
            public,
        })
    }

    pub fn generate(scope: Scope) -> Result<Self, Error> {
        if !valid_scope(&scope) {
            return Err(Error::Scope);
        }
        let generated =
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| Error::Key)?;
        Self::from_key(scope, Zeroizing::new(generated.as_ref().to_vec()))
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    pub fn save_new(&self, path: &Path) -> Result<(), Error> {
        if !crate::bounded_input::explicit_file_path(path) {
            return Err(Error::Storage);
        }
        let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(&*self.pkcs8));
        let raw = Zeroizing::new(format!(
            "{KEY_FILE_PREFIX}\n{}\n{}\n{}\n",
            self.scope.inbound,
            self.scope.endpoint,
            encoded.as_str()
        ));
        config::guarded_trust_write(path, &raw, None).map_err(storage_error)
    }

    pub fn load(path: &Path, expected: &Scope) -> Result<Self, Error> {
        if !crate::bounded_input::explicit_file_path(path) || !valid_scope(expected) {
            return Err(Error::Storage);
        }
        let raw = crate::bounded_input::read(path, KEY_FILE_MAX, true, true)
            .map_err(|_| Error::Storage)?;
        let text = std::str::from_utf8(&raw).map_err(|_| Error::Key)?;
        let mut lines = text.split('\n');
        if lines.next() != Some(KEY_FILE_PREFIX)
            || lines.next() != Some(expected.inbound.as_str())
            || lines.next() != Some(expected.endpoint.as_str())
        {
            return Err(Error::Scope);
        }
        let encoded = lines.next().ok_or(Error::Key)?;
        if lines.next() != Some("") || lines.next().is_some() {
            return Err(Error::Key);
        }
        let decoded = Zeroizing::new(URL_SAFE_NO_PAD.decode(encoded).map_err(|_| Error::Key)?);
        let canonical = Zeroizing::new(URL_SAFE_NO_PAD.encode(&*decoded));
        if canonical.as_str() != encoded {
            return Err(Error::Key);
        }
        Self::from_key(expected.clone(), decoded)
    }

    pub fn sign_descriptor(&self, descriptor: &Descriptor) -> Result<String, Error> {
        if descriptor.scope != self.scope {
            return Err(Error::Scope);
        }
        let pair = Ed25519KeyPair::from_pkcs8(&self.pkcs8).map_err(|_| Error::Key)?;
        descriptor::sign(descriptor, &pair).map_err(|_| Error::Descriptor)
    }

    fn issuer(&self, branch: Branch) -> Result<(rcgen::Certificate, rcgen::KeyPair), Error> {
        let pkcs8 = PrivatePkcs8KeyDer::from(self.pkcs8.as_slice());
        let key = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &PKCS_ED25519)
            .map_err(|_| Error::Key)?;
        let mut params = CertificateParams::default();
        params.distinguished_name = dn(issuer_name(&self.scope, branch)?);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let cert = params.self_signed(&key).map_err(|_| Error::Certificate)?;

        // Verify the library-generated issuer matches the independently
        // reconstructible anchor, refusing any encoding drift.
        let expected = pinned_anchor(&self.scope, self.public, branch)?;
        let actual =
            webpki::anchor_from_trusted_cert(cert.der()).map_err(|_| Error::Certificate)?;
        if expected.subject.as_ref() != actual.subject.as_ref()
            || expected.subject_public_key_info.as_ref() != actual.subject_public_key_info.as_ref()
            || actual.name_constraints.is_some()
        {
            return Err(Error::Certificate);
        }
        Ok((cert, key))
    }

    /// Generate a fresh leaf for one bounded TLS generation. No copied
    /// reference certificate or operator-provided TLS certificate is used.
    /// The leaf private key is separate from the long-lived identity.
    fn leaf(
        &self,
        name: &str,
        branch: Branch,
        now: OffsetDateTime,
    ) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), Error> {
        if !config::valid_dns(name) {
            return Err(Error::Scope);
        }
        let (issuer, issuer_key) = self.issuer(branch)?;
        // Ring's generated Ed25519 PKCS#8 carries the RFC 5958 public-key
        // field; the BoringSSL private-key decoder uses RFC 8410
        // PrivateKeyInfo. Generate the ephemeral TLS key in that provider
        // and import its canonical PKCS#8 into rcgen for certificate issuance.
        // The long-lived pinned Ed25519 identity and signer stay unchanged.
        let native =
            btls::pkey::PKey::generate(btls::pkey::Id::ED25519).map_err(|_| Error::Certificate)?;
        let pkcs8 = Zeroizing::new(
            native
                .private_key_to_der_pkcs8()
                .map_err(|_| Error::Certificate)?,
        );
        let leaf_key = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(pkcs8.as_slice()),
            &PKCS_ED25519,
        )
        .map_err(|_| Error::Certificate)?;
        let mut params =
            CertificateParams::new(vec![name.to_owned()]).map_err(|_| Error::Certificate)?;
        params.distinguished_name = dn("Theia TLS v1".to_owned());
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = now
            .checked_sub(Duration::seconds(CLOCK_SKEW))
            .ok_or(Error::Clock)?;
        params.not_after = now
            .checked_add(Duration::seconds(LEAF_LIFETIME))
            .ok_or(Error::Clock)?;
        let cert = params
            .signed_by(&leaf_key, &issuer, &issuer_key)
            .map_err(|_| Error::Certificate)?;
        let key = PrivatePkcs8KeyDer::from(leaf_key.serialize_der());
        Ok((cert.der().clone(), key.into()))
    }

    #[cfg(any(feature = "server-runtime", test))]
    pub(crate) fn boring_server(
        &self,
        name: &str,
        branch: Branch,
    ) -> Result<Arc<RenewingLeaf<crate::h2_btls::Server>>, Error> {
        let cache =
            RenewingLeaf::with_builder(self, name, branch, |identity, name, branch, now| {
                let (certificate, private) = identity.leaf(name, branch, now)?;
                crate::h2_btls::Server::for_carrier(&[certificate], &private, branch.carrier())
                    .map_err(|_| Error::Tls)
            })?;
        Ok(Arc::new(cache))
    }
}

/// Cache a short-lived leaf per immutable identity, name and branch.
/// Existing sessions retain their negotiated keys; renewal affects only
/// new full handshakes. The resolver never chooses a different signer.
struct CachedLeaf<T> {
    issued_at: OffsetDateTime,
    key: Arc<T>,
}

type LeafBuilder<T> =
    dyn Fn(&Identity, &str, Branch, OffsetDateTime) -> Result<T, Error> + Send + Sync;

pub(crate) struct RenewingLeaf<T> {
    identity: Identity,
    name: String,
    branch: Branch,
    build: Box<LeafBuilder<T>>,
    leaf: Mutex<CachedLeaf<T>>,
}

impl<T> fmt::Debug for RenewingLeaf<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RenewingLeaf")
            .field("branch", &self.branch)
            .finish_non_exhaustive()
    }
}

impl<T> RenewingLeaf<T> {
    fn issue(
        build: &LeafBuilder<T>,
        identity: &Identity,
        name: &str,
        branch: Branch,
        now: OffsetDateTime,
    ) -> Result<CachedLeaf<T>, Error> {
        Ok(CachedLeaf {
            issued_at: now,
            key: Arc::new(build(identity, name, branch, now)?),
        })
    }

    fn with_builder(
        identity: &Identity,
        name: &str,
        branch: Branch,
        build: impl Fn(&Identity, &str, Branch, OffsetDateTime) -> Result<T, Error>
            + Send
            + Sync
            + 'static,
    ) -> Result<Self, Error> {
        let leaf = Self::issue(&build, identity, name, branch, OffsetDateTime::now_utc())?;
        Ok(Self {
            identity: Identity {
                scope: identity.scope.clone(),
                pkcs8: Zeroizing::new(identity.pkcs8.to_vec()),
                public: identity.public,
            },
            name: name.to_owned(),
            branch,
            build: Box::new(build),
            leaf: Mutex::new(leaf),
        })
    }

    pub(crate) fn certificate_at(&self, now: OffsetDateTime) -> Result<Arc<T>, Error> {
        let mut leaf = self.leaf.lock().map_err(|_| Error::Tls)?;
        if now < leaf.issued_at {
            return Err(Error::Clock);
        }
        if now - leaf.issued_at >= Duration::seconds(LEAF_RENEWAL) {
            *leaf = Self::issue(
                self.build.as_ref(),
                &self.identity,
                &self.name,
                self.branch,
                now,
            )?;
        }
        Ok(Arc::clone(&leaf.key))
    }
}

use crate::reality_admission::HandshakeAdmission;

#[cfg(any(feature = "server-runtime", test))]
pub(crate) fn boring_quic_server(
    cache: Arc<RenewingLeaf<crate::h2_btls::Server>>,
) -> crate::quic_core::handshake_udp::Config {
    crate::quic_core::handshake_udp::Config::Boring {
        server: true,
        factory: Arc::new(move || {
            cache
                .certificate_at(OffsetDateTime::now_utc())
                .map_err(|_| ())?
                .ssl()
                .map_err(|_| ())
        }),
    }
}

/// Server-side BoringSSL REALITY. The dispatcher has its own replay window;
/// this callback checks the actual ClientHello seen by TLS against the
/// separate handshake window. No outbound ClientHello mutation is involved.
#[cfg(feature = "server-runtime")]
pub(crate) fn checked_boring_server_for_reference(
    identity: &Identity,
    value: &descriptor::Verified,
    branch: Branch,
    secret: Arc<crate::reality_admission::Secret>,
    guard: Arc<crate::reality_admission::ReplayGuard>,
    index: usize,
) -> Result<Arc<RenewingLeaf<crate::h2_btls::Server>>, Error> {
    let input = HandshakeAdmission::for_reference(value, branch, secret, index)?;
    checked_boring_server(identity, input, guard)
}

#[cfg(feature = "server-runtime")]
pub(crate) fn checked_boring_server(
    identity: &Identity,
    input: HandshakeAdmission,
    guard: Arc<crate::reality_admission::ReplayGuard>,
) -> Result<Arc<RenewingLeaf<crate::h2_btls::Server>>, Error> {
    let branch = input.branch();
    let input = Arc::new(input);
    if identity.scope() != &input.scope || identity.public_key() != input.public {
        return Err(Error::Key);
    }
    let name = input.reference.clone();
    let cache = RenewingLeaf::with_builder(
        identity,
        &name,
        branch,
        move |identity, name, branch, now| {
            let (certificate, private) = identity.leaf(name, branch, now)?;
            let input = Arc::clone(&input);
            let guard = Arc::clone(&guard);
            crate::h2_btls::Server::for_carrier_with(
                &[certificate],
                &private,
                branch.carrier(),
                move |builder| {
                    // The admitted first flight is required to carry X25519.
                    // Keep the handshake on that offered group without HRR.
                    builder
                        .set_curves_list("X25519")
                        .map_err(|_| crate::net::error::ServerError::Tls)?;
                    builder.set_select_certificate_callback(move |hello| {
                        input
                            .verify_client_hello_body(&guard, hello.as_bytes())
                            .map_err(|_| btls::ssl::SelectCertError::ERROR)
                    });
                    Ok(())
                },
            )
            .map_err(|_| Error::Tls)
        },
    )?;
    Ok(Arc::new(cache))
}

fn storage_error(error: WriteFailure) -> Error {
    match error {
        WriteFailure::BeforeReplace(_) => Error::Storage,
        WriteFailure::AfterReplace(_) => Error::Indeterminate,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration as StdDuration;
    use tokio::{
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    fn scope() -> Scope {
        Scope {
            inbound: "edge".into(),
            endpoint: "edge.example.org:443".into(),
        }
    }

    #[test]
    fn native_leaf_pkcs8_roundtrips_with_unchanged_ed25519_identity() {
        let identity = Identity::generate(scope()).unwrap();
        let public = identity.public_key();
        for branch in [Branch::H2, Branch::H3] {
            let (cert, key) = identity
                .leaf("edge.example.org", branch, OffsetDateTime::now_utc())
                .unwrap();
            let native = btls::pkey::PKey::private_key_from_der(key.secret_der()).unwrap();
            assert_eq!(native.id(), btls::pkey::Id::ED25519);
            let x509 = btls::x509::X509::from_der(cert.as_ref()).unwrap();
            assert!(native.public_eq(&x509.public_key().unwrap()));
            assert_eq!(identity.public_key(), public);
            crate::h2_btls::Server::for_carrier(&[cert], &key, branch.carrier()).unwrap();
        }
    }

    #[test]
    fn renewable_leaf_is_cached_then_replaced_without_changing_identity() {
        let identity = Identity::generate(scope()).unwrap();
        let resolver = identity
            .boring_server("edge.example.org", Branch::H2)
            .unwrap();
        let issued = resolver.leaf.lock().unwrap().issued_at;
        let initial = resolver.certificate_at(issued).unwrap();
        let cached = resolver
            .certificate_at(issued + Duration::seconds(LEAF_RENEWAL - 1))
            .unwrap();
        assert!(Arc::ptr_eq(&initial, &cached));
        let renewed_at = issued + Duration::seconds(LEAF_RENEWAL);
        let renewed = resolver.certificate_at(renewed_at).unwrap();
        assert!(!Arc::ptr_eq(&initial, &renewed));
        assert_eq!(resolver.identity.public_key(), identity.public_key());
        assert!(resolver.certificate_at(issued).is_err());
        assert!(Arc::ptr_eq(
            &renewed,
            &resolver.certificate_at(renewed_at).unwrap()
        ));
    }

    #[test]
    fn anchor_encoding_matches_library_generated_issuer_and_separates_scope() {
        let identity = Identity::generate(scope()).unwrap();
        identity.issuer(Branch::H2).unwrap();
        identity.issuer(Branch::H3).unwrap();
        let h2 = pinned_anchor(identity.scope(), identity.public_key(), Branch::H2).unwrap();
        let h3 = pinned_anchor(identity.scope(), identity.public_key(), Branch::H3).unwrap();
        assert_ne!(h2.subject.as_ref(), h3.subject.as_ref());
        let mut foreign = scope();
        foreign.inbound = "other".into();
        let other = pinned_anchor(&foreign, identity.public_key(), Branch::H2).unwrap();
        assert_ne!(h2.subject.as_ref(), other.subject.as_ref());
        assert!(boring_trust(&scope(), [0; 32], Branch::H2).is_err());
    }

    async fn tcp_attempt(
        server: crate::h2_btls::Server,
        trust: crate::own_tls::Trust,
        name: &'static str,
    ) -> bool {
        timeout(StdDuration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let client = crate::h2_btls::Client::from_trust(name, &trust).unwrap();
            let (client, server) = tokio::join!(
                async {
                    client
                        .connect(TcpStream::connect(address).await.unwrap())
                        .await
                },
                async { server.accept(listener.accept().await.unwrap().0).await },
            );
            if let Ok(client) = client {
                let server = server.unwrap();
                assert_eq!(
                    &crate::net::boringssl::exporter(
                        client.ssl(),
                        crate::transport_policy::Carrier::H2
                    )
                    .unwrap()[..],
                    &crate::net::boringssl::exporter(
                        server.ssl(),
                        crate::transport_policy::Carrier::H2
                    )
                    .unwrap()[..]
                );
                true
            } else {
                false
            }
        })
        .await
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn h2_full_tls_handshake_requires_independent_key_scope_name_and_validity() {
        let identity = Identity::generate(scope()).unwrap();
        let public = identity.public_key();
        let name = "edge.example.org";
        let server_at = |branch, now| {
            let (cert, key) = identity.leaf(name, branch, now).unwrap();
            crate::h2_btls::Server::from_der(&[cert], &key).unwrap()
        };
        let server = || server_at(Branch::H2, OffsetDateTime::now_utc());
        let client = || boring_trust(&scope(), public, Branch::H2).unwrap();
        assert!(tcp_attempt(server(), client(), name).await);
        let other = Identity::generate(scope()).unwrap();
        assert!(
            !tcp_attempt(
                server(),
                boring_trust(&scope(), other.public_key(), Branch::H2).unwrap(),
                name
            )
            .await
        );
        let mut foreign = scope();
        foreign.inbound = "different".into();
        assert!(
            !tcp_attempt(
                server(),
                boring_trust(&foreign, public, Branch::H2).unwrap(),
                name
            )
            .await
        );
        assert!(!tcp_attempt(server(), client(), "wrong.example.org").await);
        let expired = OffsetDateTime::now_utc() - Duration::seconds(LEAF_LIFETIME + 600);
        assert!(!tcp_attempt(server_at(Branch::H2, expired), client(), name).await);
        assert!(
            !tcp_attempt(
                server_at(Branch::H3, OffsetDateTime::now_utc()),
                client(),
                name
            )
            .await
        );
    }

    #[tokio::test]
    async fn native_quic_retry_preserves_independent_identity_and_exporter() {
        use crate::quic_core::{handshake_udp, listener::Listener, wire::Version};
        use tokio::net::UdpSocket;
        let identity = Identity::generate(scope()).unwrap();
        let wrong = Identity::generate(scope()).unwrap();
        let name = "edge.example.org";
        for version in [Version::V1, Version::V2] {
            for (key, valid) in [(identity.public_key(), true), (wrong.public_key(), false)] {
                let cache = identity.boring_server(name, Branch::H3).unwrap();
                let sc = boring_quic_server(cache);
                let trust = boring_trust(&scope(), key, Branch::H3).unwrap();
                let cc = crate::net::boringssl::quic_client(name, &trust).unwrap();
                let mut listener =
                    Listener::new(UdpSocket::bind("127.0.0.1:0").await.unwrap(), 2).unwrap();
                let addr = listener.local_addr();
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let (client, server) = timeout(StdDuration::from_secs(15), async {
                    tokio::join!(handshake_udp::connect(socket, addr, version, cc), async {
                        handshake_udp::accept(listener.accept().await.unwrap(), sc).await
                    },)
                })
                .await
                .unwrap();
                if valid {
                    let mut client = client.unwrap();
                    let mut server = server.unwrap();
                    let ck = client.take_channel_binding().unwrap();
                    let sk = server.take_channel_binding().unwrap();
                    assert_eq!(&ck[..], &sk[..]);
                } else {
                    assert!(client.is_err());
                    assert!(server.is_err());
                }
            }
        }
    }

    #[test]
    fn identity_key_is_create_only_and_bound_to_scope_across_restart() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "theia-identity-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("identity");
        let identity = Identity::generate(scope()).unwrap();
        identity.save_new(&path).unwrap();
        let before = std::fs::read(&path).unwrap();
        let other = Identity::generate(scope()).unwrap();
        assert!(other.save_new(&path).is_err());
        let restored = Identity::load(&path, &scope()).unwrap();
        assert_eq!(restored.public_key(), identity.public_key());
        let mut foreign = scope();
        foreign.inbound = "other".into();
        assert!(matches!(Identity::load(&path, &foreign), Err(Error::Scope)));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
