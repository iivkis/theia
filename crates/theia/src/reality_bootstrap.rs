//! Guarded REALITY provisioning and independent enrollment. The signed
//! descriptor is the single source of reference and offered-mode metadata.
//! No network activation, no automatic trust-on-first-use, no private key
//! or OS/file references in an invitation. No REALITY wire behavior claimed.
#![forbid(unsafe_code)]

use crate::invite::{self, Wire, WireSecurity};
use crate::{
    config::{self, Transport, WriteFailure, XhttpMode},
    descriptor::{self, Anchor, ClientPolicy, Scope, Verified},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sha2::{Digest, Sha256};
use std::{fmt, path::Path};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub use crate::invite::MAX_URI;
#[cfg(test)]
use crate::invite::PREFIX;
#[cfg(any(feature = "server-runtime", test))]
pub(crate) const VALIDITY: u64 = 7 * 24 * 60 * 60;

#[cfg(any(feature = "server-runtime", test))]
mod server;
#[cfg(any(feature = "server-runtime", test))]
pub use server::{initial_descriptor, refresh_descriptor, validate_publication};
#[cfg(any(feature = "client-runtime", test))]
mod client;
#[cfg(any(feature = "client-runtime", test))]
pub use client::{
    import, EnrollmentMaterial, ImportApproval, Profile, PromotionApproval, PromotionPreview,
    RecoveryApproval, RecoveryPreview,
};
#[cfg(test)]
use {
    crate::{identity_tls::Identity, reference_health},
    server::scope_of,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Format,
    Scope,
    Approval,
    Identity,
    Descriptor,
    Health,
    Grant,
    Credential,
    Storage,
    Indeterminate,
    Clock,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Format => "invalid REALITY provisioning document",
            Self::Scope => "inbound or endpoint scope differs",
            Self::Approval => "exact preview or independent identity confirmation differs",
            Self::Identity => "identity operation refused",
            Self::Descriptor => "signed descriptor rejected",
            Self::Health => "reference inventory is stale or ineligible",
            Self::Grant => "explicit enabled user grant required",
            Self::Credential => "missing or invalid credential",
            Self::Storage => "local publication refused",
            Self::Indeterminate => "local publication uncertain; inspect before retry",
            Self::Clock => "invalid local clock",
        })
    }
}
impl std::error::Error for Error {}

pub fn digest(raw: &str) -> [u8; 32] {
    Sha256::digest(raw.as_bytes()).into()
}

pub fn fingerprint(key: [u8; 32]) -> [u8; 32] {
    Sha256::digest(key).into()
}

fn key(raw: &str) -> Result<[u8; 32], Error> {
    if raw.len() != 43 {
        return Err(Error::Format);
    }
    let decoded = URL_SAFE_NO_PAD.decode(raw).map_err(|_| Error::Format)?;
    let result: [u8; 32] = decoded.try_into().map_err(|_| Error::Format)?;
    if result == [0; 32] || URL_SAFE_NO_PAD.encode(result) != raw {
        return Err(Error::Format);
    }
    Ok(result)
}

fn token(raw: &str) -> Result<[u8; 32], Error> {
    let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(raw).map_err(|_| Error::Credential)?);
    let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_slice()));
    if raw.len() != 43 || encoded.as_str() != raw {
        return Err(Error::Credential);
    }
    bytes.as_slice().try_into().map_err(|_| Error::Credential)
}

pub(crate) fn auto_policy() -> ClientPolicy {
    ClientPolicy {
        transport: Transport::Auto,
        xhttp_mode: XhttpMode::Auto,
    }
}

fn verify(
    signed: &str,
    scope: &Scope,
    public: [u8; 32],
    minimum: u64,
    policy: ClientPolicy,
    now: u64,
) -> Result<Verified, Error> {
    let anchor =
        Anchor::new(scope.clone(), public, minimum, policy).map_err(|_| Error::Descriptor)?;
    let value = descriptor::verify(signed, &anchor).map_err(|_| Error::Descriptor)?;
    value.check_time(now).map_err(|_| Error::Descriptor)?;
    Ok(value)
}

/// Incoming invitations are UNTRUSTED until explicitly matched with an
/// independently obtained public-key fingerprint. A valid self-signature
/// is not proof that the operator intended to trust the signer.
pub struct Invitation {
    scope: Scope,
    public: [u8; 32],
    revision: u64,
    signed: String,
    reference_name: String,
    path_prefix: String,
    bearer: Option<Zeroizing<[u8; 32]>>,
    admission: Option<Zeroizing<[u8; 32]>>,
}

impl Invitation {
    fn wire(&self) -> Wire {
        Wire {
            version: 1,
            carrier: "smarttheia-xhttp".into(),
            security_mode: WireSecurity::SmartReality,
            id: self.scope.inbound.clone(),
            endpoint: self.scope.endpoint.clone(),
            server_name: self.reference_name.clone(),
            path_prefix: self.path_prefix.clone(),
            transport: Transport::Auto,
            xhttp_mode: XhttpMode::Auto,
            public_key: Some(URL_SAFE_NO_PAD.encode(self.public)),
            own_anchor: None,
            minimum_revision: Some(self.revision),
            descriptor: Some(self.signed.clone()),
            token: self
                .bearer
                .as_ref()
                .map(|value| URL_SAFE_NO_PAD.encode(&value[..])),
            admission: self
                .admission
                .as_ref()
                .map(|value| URL_SAFE_NO_PAD.encode(&value[..])),
        }
    }

    pub fn encode(&self) -> Result<Zeroizing<String>, Error> {
        invite::encode_wire(&self.wire()).map_err(|_| Error::Format)
    }

    pub fn decode(uri: &str, now: u64) -> Result<Self, Error> {
        let wire = invite::decode_wire(uri).map_err(|_| Error::Format)?;
        if wire.security_mode != WireSecurity::SmartReality
            || wire.transport != Transport::Auto
            || wire.xhttp_mode != XhttpMode::Auto
        {
            return Err(Error::Format);
        }
        let public = key(wire.public_key.as_deref().ok_or(Error::Format)?)?;
        let scope = Scope {
            inbound: wire.id.clone(),
            endpoint: wire.endpoint.clone(),
        };
        let revision = wire.minimum_revision.ok_or(Error::Format)?;
        let signed = wire.descriptor.as_deref().ok_or(Error::Format)?;
        let value = verify(signed, &scope, public, revision, auto_policy(), now)?;
        let d = value.descriptor();
        if d.revision != revision
            || d.path_prefix != wire.path_prefix
            || d.references[usize::from(d.active_reference)].server_name != wire.server_name
        {
            return Err(Error::Descriptor);
        }
        let bearer = wire
            .token
            .as_deref()
            .map(token)
            .transpose()?
            .map(Zeroizing::new);
        // Admission is secret material, not a public identity key. Keep both
        // decoded bytes and the canonical encoding in zeroizing storage.
        let admission = wire
            .admission
            .as_deref()
            .map(|raw| {
                let secret = Zeroizing::new(token(raw)?);
                if *secret == [0; 32] {
                    return Err(Error::Credential);
                }
                Ok(secret)
            })
            .transpose()?;
        Ok(Self {
            scope,
            public,
            revision,
            signed: signed.to_owned(),
            reference_name: wire.server_name.clone(),
            path_prefix: wire.path_prefix.clone(),
            bearer,
            admission,
        })
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        fingerprint(self.public)
    }

    pub fn preview(&self, now: u64) -> Result<String, Error> {
        let value = verify(
            &self.signed,
            &self.scope,
            self.public,
            self.revision,
            auto_policy(),
            now,
        )?;
        let d = value.descriptor();
        Ok(format!(
            "{}\ninbound={}\nendpoint={}\nidentity_sha256={:x}\nrevision={}\nreference={}\nh3={}\ncontains_token={}",
            if self.is_access_key() {
                "Подтвердите доверие к ключу, полученному от администратора; runtime UNCHANGED"
            } else {
                "UNTRUSTED invitation; verify fingerprint independently; runtime UNCHANGED"
            },
            self.scope.inbound,
            self.scope.endpoint,
            Sha256::digest(self.public),
            self.revision,
            d.references[usize::from(d.active_reference)].server_name,
            d.h3,
            self.bearer.is_some()
        ))
    }

    /// Human-facing summary for the managed key wizard. The CLI preview
    /// retains its diagnostic fields; the ordinary user need not read them.
    #[cfg(any(feature = "client-runtime", test))]
    pub(crate) fn access_key_summary(&self) -> String {
        format!(
            "Сервер: {}\nПодключение: защищённое (REALITY)\nЛичный ключ доступа: получен\nПараметры соединения будут выбраны автоматически.",
            self.scope.endpoint
        )
    }
}

impl Invitation {
    pub fn has_token(&self) -> bool {
        self.bearer.is_some()
    }

    pub(crate) fn token_bytes(&self) -> Option<[u8; 32]> {
        self.bearer.as_ref().map(|value| **value)
    }

    pub(crate) fn is_access_key(&self) -> bool {
        self.bearer.is_some() && self.admission.is_some()
    }
}

pub fn read_text(path: &Path, max: usize, private: bool) -> Result<Zeroizing<String>, Error> {
    let bytes =
        crate::bounded_input::read(path, max as u64, true, private).map_err(|_| Error::Storage)?;
    Ok(Zeroizing::new(
        std::str::from_utf8(&bytes)
            .map_err(|_| Error::Format)?
            .to_owned(),
    ))
}

pub fn create_text(path: &Path, raw: &str) -> Result<(), Error> {
    if !crate::bounded_input::explicit_file_path(path) {
        return Err(Error::Storage);
    }
    config::guarded_trust_write(path, raw, None).map_err(|error| match error {
        WriteFailure::BeforeReplace(_) => Error::Storage,
        WriteFailure::AfterReplace(_) => Error::Indeterminate,
    })
}

pub fn read_credential(path: &Path) -> Result<Zeroizing<[u8; 32]>, Error> {
    let raw = read_text(path, 43, true)?;
    Ok(Zeroizing::new(token(&raw)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const NOW: u64 = 1000;

    fn fixture() -> (reference_health::State, Identity) {
        let plan = reference_health::Plan {
            schema_version: 1,
            inbound: "edge".into(),
            endpoint: "edge.example.org:443".into(),
            own_ips: vec!["93.184.216.1".parse().unwrap()],
            references: vec![reference_health::Target {
                server_name: "reference.example.org".into(),
                address: "93.184.216.2:443".parse().unwrap(),
            }],
        };
        let state = reference_health::State::new(
            plan,
            vec![reference_health::Evidence {
                h2_status: Some(200),
                h3_status: None,
            }],
            NOW,
        )
        .unwrap();
        let identity = Identity::generate(scope_of(&state)).unwrap();
        (state, identity)
    }

    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new() -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "theia-bootstrap-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn admission_file(scratch: &Scratch, identity: &Identity) -> std::path::PathBuf {
        let path = scratch.0.join("transferred-admission");
        crate::reality_admission::Secret::generate()
            .unwrap()
            .save_new(identity.scope(), &path)
            .unwrap();
        path
    }

    fn material<'a>(admission: &'a Path, token: Option<&'a str>) -> EnrollmentMaterial<'a> {
        EnrollmentMaterial {
            admission_path: admission,
            expected_admission: None,
            external_token: token,
        }
    }

    #[test]
    fn bootstrap_is_canonical_and_independent_confirmation_is_required() {
        let (state, identity) = fixture();
        let raw = initial_descriptor(&state, &identity, NOW).unwrap();
        let invite = Invitation::public(&identity, &raw, NOW).unwrap();
        let uri = invite.encode().unwrap();
        let received = Invitation::decode(&uri, NOW).unwrap();
        assert!(uri.len() <= crate::invite::MAX_URI);
        assert_eq!(received.encode().unwrap().as_str(), uri.as_str());
        assert_eq!(received.signed, raw);
        assert_eq!(received.fingerprint(), fingerprint(identity.public_key()));
        assert!(received.confirmed([0; 32], auto_policy(), NOW).is_err());
        received
            .confirmed(invite.fingerprint(), auto_policy(), NOW)
            .unwrap();
        assert!(received
            .confirmed(
                invite.fingerprint(),
                ClientPolicy {
                    transport: Transport::H3,
                    xhttp_mode: XhttpMode::Auto,
                },
                NOW
            )
            .is_err());
        assert!(Invitation::decode(&format!("{}=", uri.as_str()), NOW).is_err());
        assert!(Invitation::decode(&uri, NOW + VALIDITY).is_err());
        assert!(crate::invite::Invitation::decode(&uri).is_err());
        let mut wire = received.wire();
        wire.path_prefix = "/v1/substituted".into();
        assert!(invite::encode_wire(&wire).is_err());
        wire = received.wire();
        wire.security_mode = WireSecurity::OwnTls;
        assert!(invite::encode_wire(&wire).is_err());
        let wire = received.wire();
        let mut value = toml::to_string(&wire).unwrap();
        value.push_str("unknown = 1\n");
        let malicious = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(value));
        assert!(Invitation::decode(&malicious, NOW).is_err());
    }

    #[test]
    fn refresh_preserves_prefix_scope_and_advances_revision() {
        let (state, identity) = fixture();
        let raw = initial_descriptor(&state, &identity, NOW).unwrap();
        let next = refresh_descriptor(&state, &identity, &raw, NOW + 1).unwrap();
        let old = verify(
            &raw,
            identity.scope(),
            identity.public_key(),
            1,
            auto_policy(),
            NOW,
        )
        .unwrap();
        let fresh = verify(
            &next,
            identity.scope(),
            identity.public_key(),
            1,
            auto_policy(),
            NOW + 1,
        )
        .unwrap();
        assert_eq!(fresh.descriptor().revision, 2);
        assert_eq!(fresh.descriptor().path_prefix, old.descriptor().path_prefix);
        assert!(fresh.descriptor().references == old.descriptor().references);
        assert!(refresh_descriptor(&state, &identity, &raw, NOW).is_err());
        let other = Identity::generate(identity.scope().clone()).unwrap();
        assert!(refresh_descriptor(&state, &other, &raw, NOW + 1).is_err());
        let failed = state
            .record(vec![reference_health::Evidence::default()], NOW + 1)
            .unwrap();
        assert!(refresh_descriptor(&failed, &identity, &raw, NOW + 2).is_err());
    }

    #[test]
    fn guarded_client_promotion_binds_snapshot_and_preserves_credentials() {
        let (state, identity) = fixture();
        let next = Identity::generate(identity.scope().clone()).unwrap();
        let dir = Scratch::new();
        let profile_path = dir.0.join("profile.toml");
        let trust_path = dir.0.join("trust.toml");
        let initial = initial_descriptor(&state, &identity, NOW).unwrap();
        let invitation = Invitation::public(&identity, &initial, NOW)
            .unwrap()
            .encode()
            .unwrap();
        import(
            &invitation,
            ImportApproval {
                document_sha256: digest(&invitation),
                identity_sha256: fingerprint(identity.public_key()),
            },
            &profile_path,
            &trust_path,
            material(&admission_file(&dir, &identity), Some("env:THEIA_TOKEN")),
            auto_policy(),
            NOW,
        )
        .unwrap();
        let profile = Profile::read(&profile_path).unwrap();
        let profile_bytes = std::fs::read(&profile_path).unwrap();
        let mut announcement = profile.load(NOW).unwrap().descriptor().clone();
        announcement.revision = 2;
        announcement.not_before = NOW + 1;
        announcement.next_identity = Some(URL_SAFE_NO_PAD.encode(next.public_key()));
        let signed = identity.sign_descriptor(&announcement).unwrap();
        profile
            .store()
            .unwrap()
            .update_at(&signed, 1, NOW + 1)
            .unwrap();
        let mut successor = announcement.clone();
        successor.revision = 3;
        successor.next_identity = None;
        successor.not_after += VALIDITY;
        let document = next.sign_descriptor(&successor).unwrap();
        let preview = profile.preview_promotion(&document, NOW + 2).unwrap();
        assert_eq!(preview.expected_revision, 2);
        assert_eq!(preview.next_revision, 3);
        let approval = PromotionApproval {
            expected_revision: 2,
            snapshot_sha256: preview.snapshot_sha256,
            document_sha256: preview.document_sha256,
            next_identity_sha256: preview.next_identity_sha256,
        };
        let old = std::fs::read(&trust_path).unwrap();
        for wrong in [
            PromotionApproval {
                snapshot_sha256: [0; 32],
                ..approval
            },
            PromotionApproval {
                document_sha256: [0; 32],
                ..approval
            },
            PromotionApproval {
                next_identity_sha256: [0; 32],
                ..approval
            },
            PromotionApproval {
                expected_revision: 1,
                ..approval
            },
        ] {
            assert!(profile.promote(&document, wrong, NOW + 2).is_err());
            assert_eq!(std::fs::read(&trust_path).unwrap(), old);
        }
        let mut altered = successor.clone();
        altered.path_prefix = "/v1/substituted".into();
        assert!(profile
            .preview_promotion(&next.sign_descriptor(&altered).unwrap(), NOW + 2)
            .is_err());
        assert!(profile
            .preview_promotion(&document, announcement.not_after)
            .is_err());
        // Even the same revision can have a more recent durable acceptance time.
        profile
            .store()
            .unwrap()
            .update_at(&signed, 2, NOW + 3)
            .unwrap();
        assert!(profile.promote(&document, approval, NOW + 3).is_err());
        let refreshed = profile.preview_promotion(&document, NOW + 3).unwrap();
        profile
            .promote(
                &document,
                PromotionApproval {
                    snapshot_sha256: refreshed.snapshot_sha256,
                    ..approval
                },
                NOW + 3,
            )
            .unwrap();
        let reopened = Profile::read(&profile_path).unwrap();
        assert_eq!(reopened.load(NOW + 4).unwrap().signer(), next.public_key());
        assert_eq!(reopened.credential_reference(), "env:THEIA_TOKEN");
        assert_eq!(std::fs::read(&profile_path).unwrap(), profile_bytes);
        assert!(reopened.promote(&document, approval, NOW + 4).is_err());
    }

    #[test]
    fn offline_recovery_retains_revision_floor_credentials_and_scope() {
        let (state, identity) = fixture();
        let dir = Scratch::new();
        let profile_path = dir.0.join("profile.toml");
        let trust_path = dir.0.join("trust.toml");
        let raw = initial_descriptor(&state, &identity, NOW).unwrap();
        let uri = Invitation::public(&identity, &raw, NOW)
            .unwrap()
            .encode()
            .unwrap();
        import(
            &uri,
            ImportApproval {
                document_sha256: digest(&uri),
                identity_sha256: fingerprint(identity.public_key()),
            },
            &profile_path,
            &trust_path,
            material(&admission_file(&dir, &identity), Some("env:THEIA_TOKEN")),
            auto_policy(),
            NOW,
        )
        .unwrap();
        let saved = std::fs::read(&profile_path).unwrap();
        let profile = Profile::read(&profile_path).unwrap();
        let later = NOW + VALIDITY + 100;
        assert!(profile.load(later).is_err());
        let mut next = profile
            .store()
            .unwrap()
            .inspect(later)
            .unwrap()
            .descriptor()
            .clone();
        next.revision += 5;
        next.not_before = later;
        next.not_after = later + VALIDITY;
        let updated = identity.sign_descriptor(&next).unwrap();
        let preview = profile.preview_recovery(&updated, later).unwrap();
        assert!(preview.current_expired);
        assert_eq!(preview.next_revision, 6);
        let approval = RecoveryApproval {
            snapshot_sha256: preview.snapshot_sha256,
            expected_revision: 1,
            document_sha256: digest(&updated),
            identity_sha256: fingerprint(identity.public_key()),
        };
        assert!(profile
            .recover(
                &updated,
                RecoveryApproval {
                    document_sha256: [0; 32],
                    ..approval
                },
                later
            )
            .is_err());
        assert!(profile
            .recover(
                &updated,
                RecoveryApproval {
                    identity_sha256: [0; 32],
                    ..approval
                },
                later
            )
            .is_err());
        assert!(profile
            .recover(
                &updated,
                RecoveryApproval {
                    snapshot_sha256: [0; 32],
                    ..approval
                },
                later
            )
            .is_err());
        // Even a valid equal-revision snapshot with a changed acceptance
        // timestamp must require a fresh operator preview.
        profile.store().unwrap().update(&raw, NOW + 1).unwrap();
        assert!(profile.recover(&updated, approval, later).is_err());
        let approval = RecoveryApproval {
            snapshot_sha256: profile
                .preview_recovery(&updated, later)
                .unwrap()
                .snapshot_sha256,
            ..approval
        };
        let stranger = Identity::generate(identity.scope().clone()).unwrap();
        assert!(profile
            .preview_recovery(&stranger.sign_descriptor(&next).unwrap(), later)
            .is_err());
        profile.recover(&updated, approval, later).unwrap();
        assert_eq!(
            Profile::read(&profile_path)
                .unwrap()
                .load(later)
                .unwrap()
                .descriptor()
                .revision,
            6
        );
        assert!(profile.recover(&updated, approval, later).is_err());
        assert!(profile.preview_recovery(&raw, later).is_err());
        assert_eq!(std::fs::read(&profile_path).unwrap(), saved);
        assert_eq!(profile.credential_reference(), "env:THEIA_TOKEN");
    }

    #[test]
    fn import_publishes_last_and_preserves_existing_profile() {
        let (state, identity) = fixture();
        let raw = initial_descriptor(&state, &identity, NOW).unwrap();
        let uri = Invitation::public(&identity, &raw, NOW)
            .unwrap()
            .encode()
            .unwrap();
        let scratch = Scratch::new();
        let profile = scratch.0.join("profile.toml");
        let trust = scratch.0.join("trust.toml");
        let expected = digest(&uri);
        let pin = fingerprint(identity.public_key());
        let admission = admission_file(&scratch, &identity);
        assert_eq!(
            import(
                &uri,
                ImportApproval {
                    document_sha256: expected,
                    identity_sha256: [0; 32]
                },
                &profile,
                &trust,
                material(&admission, Some("env:TEST_TOKEN")),
                auto_policy(),
                NOW
            ),
            Err(Error::Approval)
        );
        assert!(!profile.exists() && !trust.exists());
        assert_eq!(
            import(
                &uri,
                ImportApproval {
                    document_sha256: expected,
                    identity_sha256: pin
                },
                &profile,
                &trust,
                material(&admission, None),
                auto_policy(),
                NOW
            ),
            Err(Error::Credential)
        );
        assert!(!profile.exists() && !trust.exists());
        import(
            &uri,
            ImportApproval {
                document_sha256: expected,
                identity_sha256: pin,
            },
            &profile,
            &trust,
            material(&admission, Some("env:TEST_TOKEN")),
            auto_policy(),
            NOW,
        )
        .unwrap();
        let before = std::fs::read(&profile).unwrap();
        let loaded = Profile::read(&profile).unwrap();
        assert_eq!(loaded.credential_reference(), "env:TEST_TOKEN");
        assert_eq!(loaded.load(NOW).unwrap().signer(), identity.public_key());
        let copied = loaded.admission_ref.strip_prefix("file:").unwrap();
        assert_ne!(Path::new(copied), admission);
        assert!(loaded.admission().is_ok());
        std::fs::remove_file(&admission).unwrap();
        assert!(loaded.admission().is_ok());
        assert_eq!(
            import(
                &uri,
                ImportApproval {
                    document_sha256: expected,
                    identity_sha256: pin
                },
                &profile,
                &trust,
                material(&admission, Some("env:OTHER")),
                auto_policy(),
                NOW
            ),
            Err(Error::Storage)
        );
        assert_eq!(std::fs::read(&profile).unwrap(), before);
        let next = refresh_descriptor(&state, &identity, &raw, NOW + 1).unwrap();
        loaded
            .store()
            .unwrap()
            .update_at(&next, 1, NOW + 1)
            .unwrap();
        assert_eq!(
            Profile::read(&profile)
                .unwrap()
                .load(NOW + 1)
                .unwrap()
                .descriptor()
                .revision,
            2
        );
        std::fs::remove_file(copied).unwrap();
        crate::reality_admission::Secret::generate()
            .unwrap()
            .save_new(identity.scope(), Path::new(copied))
            .unwrap();
        assert!(matches!(Profile::read(&profile), Err(Error::Credential)));
        assert!(loaded.load(NOW + 1).is_err());
    }

    #[test]
    fn confidential_invite_checks_existing_enabled_grant_and_redacts_token() {
        let (state, identity) = fixture();
        let raw = initial_descriptor(&state, &identity, NOW).unwrap();
        let credential = [42u8; 32];
        let source = include_str!("../../../examples/server.toml")
            .replace(
                "REPLACE_WITH_64_LOWERCASE_HEX",
                &format!("{:x}", Sha256::digest(credential)),
            )
            .replace("id = \"public\"", "id = \"edge\"");
        let config::Config::Server(mut server) = config::parse(&source).unwrap() else {
            panic!()
        };
        let admission = crate::reality_admission::Secret::generate().unwrap();
        let invite = Invitation::issued(
            &identity,
            &raw,
            &server,
            "device-a",
            &credential,
            &admission,
            NOW,
        )
        .unwrap();
        assert!(!invite
            .preview(NOW)
            .unwrap()
            .contains(&URL_SAFE_NO_PAD.encode(credential)));
        let uri = invite.encode().unwrap();
        let scratch = Scratch::new();
        let profile = scratch.0.join("profile.toml");
        let trust = scratch.0.join("trust.toml");
        import(
            &uri,
            ImportApproval {
                document_sha256: digest(&uri),
                identity_sha256: invite.fingerprint(),
            },
            &profile,
            &trust,
            material(Path::new(""), None),
            auto_policy(),
            NOW,
        )
        .unwrap();
        let loaded = Profile::read(&profile).unwrap();
        assert_eq!(
            loaded.admission().unwrap().commitment(),
            admission.commitment()
        );
        let path = loaded.credential_reference().strip_prefix("file:").unwrap();
        assert_eq!(
            std::fs::read_to_string(path).unwrap(),
            URL_SAFE_NO_PAD.encode(credential)
        );
        assert!(!std::fs::read_to_string(&profile)
            .unwrap()
            .contains(&URL_SAFE_NO_PAD.encode(credential)));
        server.server.users[0].disabled = true;
        assert!(Invitation::issued(
            &identity,
            &raw,
            &server,
            "device-a",
            &credential,
            &admission,
            NOW
        )
        .is_err());
    }
}
