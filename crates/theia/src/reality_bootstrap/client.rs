//! Client-owned enrollment, credential material and trust transitions.
use super::*;
use serde::{Deserialize, Serialize};

const MAX_PROFILE: usize = 64 * 1024;

/// The imported independent root lives outside the mutable signed history.
/// This record is published last, after the trust snapshot exists. A failed
/// import cannot overwrite a profile, change the active profile or OS proxy.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    schema_version: u16,
    inbound: String,
    endpoint: String,
    public_key: String,
    minimum_revision: u64,
    transport: Transport,
    xhttp_mode: XhttpMode,
    trust_store: String,
    auth_token: String,
    pub(super) admission_ref: String,
    admission_commitment: [u8; 32],
}

type CredentialMaterial = ([u8; 32], Zeroizing<[u8; 32]>, u64);

impl Profile {
    fn anchor(&self) -> Result<Anchor, Error> {
        if self.schema_version != 1
            || !config::valid_secret_ref(&self.auth_token)
            || !crate::bounded_input::explicit_file_path(Path::new(&self.trust_store))
            || !self
                .admission_ref
                .strip_prefix("file:")
                .is_some_and(|path| crate::bounded_input::explicit_file_path(Path::new(path)))
        {
            return Err(Error::Format);
        }
        Anchor::new(
            Scope {
                inbound: self.inbound.clone(),
                endpoint: self.endpoint.clone(),
            },
            key(&self.public_key)?,
            self.minimum_revision,
            ClientPolicy {
                transport: self.transport,
                xhttp_mode: self.xhttp_mode,
            },
        )
        .map_err(|_| Error::Descriptor)
    }

    pub fn read(path: &Path) -> Result<Self, Error> {
        Self::read_snapshot(path).map(|(profile, _)| profile)
    }

    pub(crate) fn read_snapshot(path: &Path) -> Result<(Self, [u8; 32]), Error> {
        let raw = read_text(path, MAX_PROFILE, true)?;
        let profile: Self = toml::from_str(&raw).map_err(|_| Error::Format)?;
        profile.anchor()?;
        profile.admission()?;
        Ok((profile, digest(&raw)))
    }

    pub fn load(&self, now: u64) -> Result<Verified, Error> {
        self.admission()?;
        descriptor::Store::new(Path::new(&self.trust_store), self.anchor()?)
            .map_err(|_| Error::Storage)?
            .load(now)
            .map_err(|_| Error::Descriptor)
    }

    pub fn store(&self) -> Result<descriptor::Store, Error> {
        descriptor::Store::new(Path::new(&self.trust_store), self.anchor()?)
            .map_err(|_| Error::Storage)
    }

    /// Credential rotation is bound to the exact current trusted descriptor.
    /// A confidential link may carry a new bearer, never new trust.
    pub(crate) fn credential_material(
        &self,
        uri: &str,
        now: u64,
    ) -> Result<CredentialMaterial, Error> {
        let current_admission = self.admission()?;
        let (snapshot, current) = self
            .store()?
            .inspect_bound(now)
            .map_err(|_| Error::Descriptor)?;
        current.check_time(now).map_err(|_| Error::Descriptor)?;
        let invite = Invitation::decode(uri, now)?;
        if !bool::from(
            invite
                .embedded_admission()?
                .commitment()
                .ct_eq(&current_admission.commitment()),
        ) || invite.scope != current.descriptor().scope
            || invite.public != current.signer()
            || invite.revision != current.descriptor().revision
        {
            return Err(Error::Approval);
        }
        let verified = verify(
            &invite.signed,
            &invite.scope,
            invite.public,
            invite.revision,
            self.policy(),
            now,
        )?;
        if verified.payload_sha256() != current.payload_sha256() {
            return Err(Error::Approval);
        }
        Ok((
            snapshot,
            invite.bearer.ok_or(Error::Credential)?,
            invite.revision,
        ))
    }

    pub(crate) fn same_trust_as(&self, other: &Self) -> bool {
        let mut comparison = other.clone();
        comparison.auth_token.clone_from(&self.auth_token);
        self == &comparison
    }

    pub(crate) fn credential_enrollment(
        &self,
        reference: &str,
    ) -> Result<Zeroizing<String>, Error> {
        let mut next = self.clone();
        next.auth_token = reference.to_owned();
        next.anchor()?;
        next.admission()?;
        let encoded = Zeroizing::new(toml::to_string(&next).map_err(|_| Error::Format)?);
        if encoded.len() > MAX_PROFILE {
            return Err(Error::Format);
        }
        Ok(encoded)
    }

    /// Offline recovery from an expired descriptor or missed revisions.
    /// The persisted current signer (not the original enrollment key after
    /// promotion) is authoritative. No network, credential or profile writes.
    pub fn preview_recovery(&self, signed: &str, now: u64) -> Result<RecoveryPreview, Error> {
        self.admission()?;
        let (snapshot_sha256, current, next) = self
            .store()?
            .preview_update_bound(signed, now)
            .map_err(|_| Error::Descriptor)?;
        let revision = current.descriptor().revision;
        if current.signer() != next.signer() || next.descriptor().revision <= revision {
            return Err(Error::Descriptor);
        }
        Ok(RecoveryPreview {
            snapshot_sha256,
            expected_revision: revision,
            next_revision: next.descriptor().revision,
            identity_sha256: fingerprint(next.signer()),
            document_sha256: digest(signed),
            current_expired: current.check_time(now).is_err(),
            reference_changed: current.descriptor().references != next.descriptor().references
                || current.descriptor().active_reference != next.descriptor().active_reference,
        })
    }

    /// Explicit operator recovery, including skipped revisions under the
    /// current trusted signer. Never accepts a new identity via this path.
    /// Store CAS retains rollback/equivocation and local policy checks.
    pub fn recover(&self, signed: &str, approval: RecoveryApproval, now: u64) -> Result<(), Error> {
        let preview = self.preview_recovery(signed, now)?;
        if preview.expected_revision != approval.expected_revision
            || !bool::from(preview.snapshot_sha256.ct_eq(&approval.snapshot_sha256))
            || !bool::from(preview.document_sha256.ct_eq(&approval.document_sha256))
            || !bool::from(preview.identity_sha256.ct_eq(&approval.identity_sha256))
        {
            return Err(Error::Approval);
        }
        self.store()?
            .update_bound(
                signed,
                approval.expected_revision,
                approval.snapshot_sha256,
                now,
            )
            .map_err(|error| match error {
                descriptor::Error::Indeterminate => Error::Indeterminate,
                _ => Error::Descriptor,
            })?;
        Ok(())
    }

    /// Preview the already-announced successor, signed by that successor.
    /// A missed/expired overlap is not recoverable using an old key alone.
    pub fn preview_promotion(&self, signed: &str, now: u64) -> Result<PromotionPreview, Error> {
        let (snapshot_sha256, old, next) = self
            .store()?
            .preview_promotion_bound(signed, now)
            .map_err(|_| Error::Descriptor)?;
        let a = old.descriptor();
        let b = next.descriptor();
        // A trust change is not an implicit change of operational parameters.
        if a.references != b.references
            || a.active_reference != b.active_reference
            || a.h3 != b.h3
            || a.stream_one != b.stream_one
            || a.stream_up != b.stream_up
            || a.path_prefix != b.path_prefix
            || a.padding != b.padding
            || a.rotation != b.rotation
            || b.revision != a.revision.checked_add(1).ok_or(Error::Descriptor)?
            || b.next_identity.is_some()
        {
            return Err(Error::Descriptor);
        }
        Ok(PromotionPreview {
            expected_revision: a.revision,
            next_revision: b.revision,
            current_identity_sha256: fingerprint(old.signer()),
            next_identity_sha256: fingerprint(next.signer()),
            document_sha256: digest(signed),
            snapshot_sha256,
            overlap_ends_at: a.not_after,
        })
    }

    pub fn promote(
        &self,
        signed: &str,
        approval: PromotionApproval,
        now: u64,
    ) -> Result<(), Error> {
        let preview = self.preview_promotion(signed, now)?;
        if preview.expected_revision != approval.expected_revision
            || !bool::from(preview.snapshot_sha256.ct_eq(&approval.snapshot_sha256))
            || !bool::from(preview.document_sha256.ct_eq(&approval.document_sha256))
            || !bool::from(
                preview
                    .next_identity_sha256
                    .ct_eq(&approval.next_identity_sha256),
            )
        {
            return Err(Error::Approval);
        }
        let (snapshot, _, next) = self
            .store()?
            .preview_promotion_bound(signed, now)
            .map_err(|_| Error::Descriptor)?;
        if !bool::from(snapshot.ct_eq(&approval.snapshot_sha256)) {
            return Err(Error::Approval);
        }
        self.store()?
            .promote_bound(
                signed,
                approval.expected_revision,
                next.signer(),
                approval.snapshot_sha256,
                now,
            )
            .map_err(|error| match error {
                descriptor::Error::Indeterminate => Error::Indeterminate,
                _ => Error::Descriptor,
            })?;
        Ok(())
    }

    /// Reopen the private copied admission material and bind it to this
    /// enrollment. No fallback to a public-only marker or bearer.
    pub fn admission(&self) -> Result<crate::reality_admission::Secret, Error> {
        let path = self
            .admission_ref
            .strip_prefix("file:")
            .ok_or(Error::Credential)?;
        let scope = Scope {
            inbound: self.inbound.clone(),
            endpoint: self.endpoint.clone(),
        };
        let secret = crate::reality_admission::Secret::load(&scope, Path::new(path))
            .map_err(|_| Error::Credential)?;
        if !bool::from(secret.commitment().ct_eq(&self.admission_commitment)) {
            return Err(Error::Credential);
        }
        Ok(secret)
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
    pub fn policy(&self) -> ClientPolicy {
        ClientPolicy {
            transport: self.transport,
            xhttp_mode: self.xhttp_mode,
        }
    }
    pub fn enrollment_identity(&self) -> Result<[u8; 32], Error> {
        Ok(fingerprint(key(&self.public_key)?))
    }

    pub fn credential_reference(&self) -> &str {
        &self.auth_token
    }
}

/// Redacted explicit client-side identity promotion. No credential material.
#[derive(Debug, PartialEq, Eq)]
pub struct PromotionPreview {
    pub expected_revision: u64,
    pub next_revision: u64,
    pub current_identity_sha256: [u8; 32],
    pub next_identity_sha256: [u8; 32],
    pub document_sha256: [u8; 32],
    pub snapshot_sha256: [u8; 32],
    pub overlap_ends_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PromotionApproval {
    pub expected_revision: u64,
    pub snapshot_sha256: [u8; 32],
    pub document_sha256: [u8; 32],
    pub next_identity_sha256: [u8; 32],
}

/// Redacted offline recovery preview. All values are public trust metadata.
#[derive(Debug, PartialEq, Eq)]
pub struct RecoveryPreview {
    pub snapshot_sha256: [u8; 32],
    pub expected_revision: u64,
    pub next_revision: u64,
    pub identity_sha256: [u8; 32],
    pub document_sha256: [u8; 32],
    pub current_expired: bool,
    pub reference_changed: bool,
}

#[derive(Clone, Copy)]
pub struct RecoveryApproval {
    pub snapshot_sha256: [u8; 32],
    pub expected_revision: u64,
    pub document_sha256: [u8; 32],
    pub identity_sha256: [u8; 32],
}

/// Two independent confirmations: exact received bytes and an identity
/// fingerprint obtained outside the invitation.
#[derive(Clone, Copy)]
pub struct ImportApproval {
    pub document_sha256: [u8; 32],
    pub identity_sha256: [u8; 32],
}

/// Admission material is transferred independently of the invitation.
/// A UI may bind the exact private preview without ever displaying it.
#[derive(Clone, Copy)]
pub struct EnrollmentMaterial<'a> {
    pub admission_path: &'a Path,
    pub expected_admission: Option<[u8; 32]>,
    pub external_token: Option<&'a str>,
}

impl Invitation {
    pub(super) fn confirmed(
        &self,
        expected: [u8; 32],
        policy: ClientPolicy,
        now: u64,
    ) -> Result<Anchor, Error> {
        if !bool::from(self.fingerprint().ct_eq(&expected)) {
            return Err(Error::Approval);
        }
        verify(
            &self.signed,
            &self.scope,
            self.public,
            self.revision,
            policy,
            now,
        )?;
        Anchor::new(self.scope.clone(), self.public, self.revision, policy)
            .map_err(|_| Error::Descriptor)
    }
    fn embedded_admission(&self) -> Result<crate::reality_admission::Secret, Error> {
        let value = self.admission.as_ref().ok_or(Error::Credential)?;
        crate::reality_admission::Secret::new(**value).map_err(|_| Error::Credential)
    }

    pub(crate) fn admission_preview(&self, path: &Path) -> Result<[u8; 32], Error> {
        if self.is_access_key() {
            return Ok(self.embedded_admission()?.commitment());
        }
        crate::reality_admission::Secret::load(&self.scope, path)
            .map(|secret| secret.commitment())
            .map_err(|_| Error::Credential)
    }
}

pub fn import(
    uri: &str,
    approval: ImportApproval,
    profile_path: &Path,
    trust_path: &Path,
    material: EnrollmentMaterial<'_>,
    policy: ClientPolicy,
    now: u64,
) -> Result<(), Error> {
    if !bool::from(digest(uri).ct_eq(&approval.document_sha256)) {
        return Err(Error::Approval);
    }
    if !crate::bounded_input::explicit_file_path(profile_path)
        || !crate::bounded_input::explicit_file_path(trust_path)
        || profile_path == trust_path
    {
        return Err(Error::Storage);
    }
    // Early refusal; the final create-only CAS remains authoritative.
    for path in [profile_path, trust_path] {
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(Error::Storage),
        }
    }
    let invitation = Invitation::decode(uri, now)?;
    let anchor = invitation.confirmed(approval.identity_sha256, policy, now)?;
    let admission = if invitation.is_access_key() {
        invitation.embedded_admission()?
    } else {
        crate::reality_admission::Secret::load(&invitation.scope, material.admission_path)
            .map_err(|_| Error::Credential)?
    };
    let admission_commitment = admission.commitment();
    if material
        .expected_admission
        .is_some_and(|expected| !bool::from(expected.ct_eq(&admission_commitment)))
    {
        return Err(Error::Approval);
    }
    let trust_store = trust_path.to_str().ok_or(Error::Storage)?.to_owned();
    let mut staged = None;
    let auth_token = match (&invitation.bearer, material.external_token) {
        (Some(bearer), None) => {
            let guard = crate::client_import::PrivateBearer::create(profile_path, bearer)
                .map_err(|_| Error::Storage)?;
            let reference = guard.reference().map_err(|_| Error::Storage)?;
            staged = Some(guard);
            reference
        }
        (None, Some(reference)) if config::valid_secret_ref(reference) => reference.to_owned(),
        _ => return Err(Error::Credential),
    };
    let mut staged_admission = admission
        .stage_for_profile(&invitation.scope, profile_path)
        .map_err(|_| Error::Storage)?;
    let admission_ref = staged_admission.reference().map_err(|_| Error::Storage)?;
    let profile = Profile {
        schema_version: 1,
        inbound: invitation.scope.inbound.clone(),
        endpoint: invitation.scope.endpoint.clone(),
        public_key: URL_SAFE_NO_PAD.encode(invitation.public),
        minimum_revision: invitation.revision,
        transport: policy.transport,
        xhttp_mode: policy.xhttp_mode,
        trust_store,
        auth_token,
        admission_ref,
        admission_commitment,
    };
    profile.anchor()?;
    let raw = Zeroizing::new(toml::to_string(&profile).map_err(|_| Error::Format)?);
    if raw.len() > MAX_PROFILE {
        return Err(Error::Format);
    }
    let store = descriptor::Store::new(trust_path, anchor).map_err(|_| Error::Storage)?;
    store
        .initialize(&invitation.signed, now)
        .map_err(|error| match error {
            descriptor::Error::Indeterminate => Error::Indeterminate,
            _ => Error::Storage,
        })?;
    // A trust file can remain orphaned if the final publication fails.
    // Never remove a path which might be observed/replaced by another process.
    match config::guarded_trust_write(profile_path, &raw, None) {
        Ok(()) => {
            staged_admission.commit();
            if let Some(guard) = &mut staged {
                guard.commit();
            }
            Ok(())
        }
        Err(WriteFailure::AfterReplace(_)) => {
            staged_admission.commit();
            if let Some(guard) = &mut staged {
                guard.commit();
            }
            Err(Error::Indeterminate)
        }
        Err(WriteFailure::BeforeReplace(_)) => Err(Error::Storage),
    }
}
