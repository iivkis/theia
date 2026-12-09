//! Client-owned registration, credential refresh and trust review.
use super::*;
use crate::config::{Profile, RealityClientBinding};

pub(super) fn approved_client_profile(
    r: &ClientRequest,
    now: u64,
) -> Result<(Profile, crate::descriptor::Verified), Error> {
    if !config::valid_id(&r.id) {
        return Err(Error::Scope);
    }
    let (profile, enrollment_sha256) = bootstrap::Profile::read_snapshot(&r.enrollment)?;
    if !bool::from(profile.enrollment_identity()?.ct_eq(&r.identity_sha256)) {
        return Err(Error::Approval);
    }
    let value = profile.load(now)?;
    let policy = profile.policy();
    let host = profile.endpoint().rsplit_once(':').ok_or(Error::Scope)?.0;
    let entry = Profile {
        id: r.id.clone(),
        path_prefix: None,
        server: profile.endpoint().to_owned(),
        server_name: host.to_owned(),
        auth_token: profile.credential_reference().to_owned(),
        security_mode: SecurityMode::SmartReality,
        reality_profile: Some(RealityClientBinding {
            enrollment: path_string(&r.enrollment)?,
            enrollment_sha256,
            identity_sha256: r.identity_sha256,
        }),
        xhttp_mode: Some(policy.xhttp_mode),
        tls_ca: None,
        transport: policy.transport,
        quic_connect_timeout_ms: 1600,
        quic_negative_cache_ttl_s: 900,
        direct_dpi: None,
        direct_dpi_stun: None,
    };
    Ok((entry, value))
}

pub(crate) fn first_client_candidate(r: &ClientRequest, now: u64) -> Result<Config, Error> {
    let (profile, _) = approved_client_profile(r, now)?;
    let candidate = Config::Client(config::ClientDocument {
        schema_version: 1,
        management: config::Management {
            ipc: "auto".into(),
            log_level: "info".into(),
        },
        ui: config::Ui {
            language: "ru".into(),
        },
        client: config::ClientSettings {
            active_profile: r.id.clone(),
            ingress_mode: config::IngressMode::SystemProxy,
            profiles: vec![profile],
            proxy: config::LocalProxy {
                http_listen: "127.0.0.1:7890".into(),
                socks5_listen: "127.0.0.1:7891".into(),
            },
        },
    });
    candidate.validate().map_err(|_| Error::Format)?;
    Ok(candidate)
}

/// Validate the immutable enrollment pinned by the shared config before
/// interpreting mutable trust history. A copied/replaced profile, changed
/// bearer ref or independently edited mode must not silently take effect.
pub(crate) fn pinned_client(profile: &Profile) -> Result<bootstrap::Profile, Error> {
    if profile.security_mode != SecurityMode::SmartReality || profile.tls_ca.is_some() {
        return Err(Error::Format);
    }
    let binding = profile.reality_profile.as_ref().ok_or(Error::Format)?;
    let (enrollment, digest) = bootstrap::Profile::read_snapshot(Path::new(&binding.enrollment))?;
    if !bool::from(digest.ct_eq(&binding.enrollment_sha256))
        || !bool::from(
            enrollment
                .enrollment_identity()?
                .ct_eq(&binding.identity_sha256),
        )
        || enrollment.endpoint() != profile.server
        || enrollment.credential_reference() != profile.auth_token
        || enrollment.policy().transport != profile.transport
        || enrollment.policy().xhttp_mode != profile.effective_xhttp_mode()
    {
        return Err(Error::Approval);
    }
    Ok(enrollment)
}

/// A credential refresh stages new private files; the config CAS is the
/// publication point. Neither the original enrollment nor trust is rewritten.
struct CredentialPrepared {
    original: Vec<u8>,
    candidate: Config,
    enrollment: bootstrap::Profile,
    bearer: zeroize::Zeroizing<[u8; 32]>,
    trust_snapshot: [u8; 32],
    approval: [u8; 32],
    revision: u64,
}

fn prepare_credential(
    path: &Path,
    id: &str,
    source: &Path,
    now: u64,
) -> Result<CredentialPrepared, Error> {
    path_string(path)?;
    path_string(source)?;
    let original = config::editor_bytes(path).map_err(|_| Error::Storage)?;
    let candidate = config::parse(std::str::from_utf8(&original).map_err(|_| Error::Format)?)
        .map_err(|_| Error::Format)?;
    let Config::Client(doc) = &candidate else {
        return Err(Error::Format);
    };
    let profile = doc
        .client
        .profiles
        .iter()
        .find(|p| p.id == id)
        .ok_or(Error::Scope)?;
    let enrollment = pinned_client(profile)?;
    let uri = bootstrap::read_text(source, bootstrap::MAX_URI, true)?;
    let (trust_snapshot, bearer, revision) = enrollment.credential_material(&uri, now)?;
    let mut h = Sha256::new();
    h.update(b"Theia/REALITY-credential-refresh/v1\0");
    for part in [
        original.as_slice(),
        id.as_bytes(),
        uri.as_bytes(),
        trust_snapshot.as_slice(),
    ] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    Ok(CredentialPrepared {
        original,
        candidate,
        enrollment,
        bearer,
        trust_snapshot,
        approval: h.finalize().into(),
        revision,
    })
}

pub(crate) fn preview_credential_refresh(
    path: &Path,
    id: &str,
    source: &Path,
    now: u64,
) -> Result<([u8; 32], u64), Error> {
    let p = prepare_credential(path, id, source, now)?;
    Ok((p.approval, p.revision))
}

pub(crate) fn preview_credential_refresh_for_editor(
    path: &Path,
    digest: [u8; 32],
    id: &str,
    source: &Path,
    now: u64,
) -> Result<([u8; 32], u64), Error> {
    let p = prepare_credential(path, id, source, now)?;
    if <[u8; 32]>::from(Sha256::digest(&p.original)) != digest {
        return Err(Error::Approval);
    }
    Ok((p.approval, p.revision))
}

pub(crate) fn save_credential_refresh(
    path: &Path,
    id: &str,
    source: &Path,
    expected: [u8; 32],
    now: u64,
) -> Result<(), Error> {
    let mut p = prepare_credential(path, id, source, now)?;
    if !bool::from(p.approval.ct_eq(&expected)) {
        return Err(Error::Approval);
    }
    let mut bearer =
        crate::client_import::PrivateBearer::create(path, &p.bearer).map_err(|_| Error::Storage)?;
    let reference = bearer.reference().map_err(|_| Error::Storage)?;
    let raw = p.enrollment.credential_enrollment(&reference)?;
    let mut enrollment = crate::client_import::PrivateBearer::create_payload(
        path,
        "enrollment",
        "profile.toml",
        raw.as_bytes(),
    )
    .map_err(|_| Error::Storage)?;
    let enrollment_ref = enrollment.reference().map_err(|_| Error::Storage)?;
    let enrollment_path = enrollment_ref.strip_prefix("file:").ok_or(Error::Storage)?;
    let Config::Client(doc) = &mut p.candidate else {
        return Err(Error::Format);
    };
    let profile = doc
        .client
        .profiles
        .iter_mut()
        .find(|x| x.id == id)
        .ok_or(Error::Scope)?;
    let binding = profile.reality_profile.as_mut().ok_or(Error::Format)?;
    binding.enrollment = enrollment_path.to_owned();
    binding.enrollment_sha256 = bootstrap::digest(&raw);
    profile.auth_token = reference;
    // Check the trust snapshot again before publishing. Later legitimate
    // trust updates use the same store and retain its monotonic floor.
    let (snapshot, _) = p
        .enrollment
        .store()?
        .inspect_bound(now)
        .map_err(|_| Error::Descriptor)?;
    if snapshot != p.trust_snapshot {
        return Err(Error::Approval);
    }
    let updated = pinned_client(profile)?;
    if !p.enrollment.same_trust_as(&updated) {
        return Err(Error::Approval);
    }
    match config::guarded_write(path, &p.candidate, &p.original) {
        Ok(_) => {
            bearer.commit();
            enrollment.commit();
            Ok(())
        }
        Err(WriteFailure::AfterReplace(_)) => {
            bearer.commit();
            enrollment.commit();
            Err(Error::Indeterminate)
        }
        Err(WriteFailure::BeforeReplace(_)) => Err(Error::Storage),
    }
}

/// Runtime Apply may accept a replacement enrollment only if every
/// trust-bearing field stays equal and the selected credential changes.
pub(crate) fn credential_only_change(old: &Profile, new: &Profile) -> bool {
    if old.auth_token == new.auth_token
        || old.direct_dpi != new.direct_dpi
        || old.direct_dpi_stun != new.direct_dpi_stun
    {
        return false;
    }
    match (pinned_client(old), pinned_client(new)) {
        (Ok(a), Ok(b)) => a.same_trust_as(&b),
        _ => false,
    }
}

pub fn validate_client(profile: &Profile, now: u64) -> Result<crate::descriptor::Verified, Error> {
    pinned_client(profile)?.load(now)
}

/// Human-facing status; the diagnostic CLI report remains unchanged.
pub(crate) fn client_status_expected(
    path: &Path,
    expected: [u8; 32],
    id: &str,
    now: u64,
) -> Result<String, Error> {
    let Config::Client(doc) = status_saved_document(path, expected)? else {
        return Err(Error::Format);
    };
    let profile = doc
        .client
        .profiles
        .iter()
        .find(|p| p.id == id)
        .ok_or(Error::Scope)?;
    let enrollment = pinned_client(profile)?;
    let value = enrollment
        .store()?
        .inspect(now)
        .map_err(|_| Error::Descriptor)?;
    let modes = value.effective_modes();
    let yes = |v| {
        if v {
            "доступен"
        } else {
            "недоступен"
        }
    };
    let valid = value.check_time(now).is_ok();
    Ok(format!(
        "Сервер: {}\nЗащита: REALITY\nПрофиль выбран для запуска: {}\nРежим передачи: автоматически\nОписание сервера: версия {} · {}\nПоддержка: H2 {}, H3 {}\nРежимы XHTTP: stream-one {}, stream-up {}\n{}\nСвязь с сервером пока не проверена этим экраном.",
        profile.server, if doc.client.active_profile == id { "да" } else { "нет" },
        value.descriptor().revision, if valid { "актуально" } else { "не действует сейчас" },
        yes(modes.h2), yes(modes.h3), yes(modes.stream_one), yes(modes.stream_up),
        if valid { "Можно перейти к проверке при запуске." } else { "Требуется восстановить доверие через администратора." }
    ))
}

fn exact_client_record(path: &Path, expected: [u8; 32], id: &str) -> Result<Profile, Error> {
    path_string(path)?;
    let raw = config::editor_bytes(path).map_err(|_| Error::Storage)?;
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    if digest != expected {
        return Err(Error::Approval);
    }
    let Config::Client(doc) = config::parse(std::str::from_utf8(&raw).map_err(|_| Error::Format)?)
        .map_err(|_| Error::Format)?
    else {
        return Err(Error::Format);
    };
    doc.client
        .profiles
        .into_iter()
        .find(|p| p.id == id && p.security_mode == SecurityMode::SmartReality)
        .ok_or(Error::Scope)
}

enum TrustApproval {
    Recover(bootstrap::RecoveryApproval),
    Promote(bootstrap::PromotionApproval),
}
pub(crate) struct TrustReview {
    source: PathBuf,
    approval: TrustApproval,
    report: String,
}
impl TrustReview {
    pub(crate) fn report(&self) -> &str {
        &self.report
    }
    pub(crate) fn prepare(
        path: &Path,
        digest: [u8; 32],
        id: &str,
        source: &Path,
        promote: bool,
        now: u64,
    ) -> Result<Self, Error> {
        path_string(source)?;
        let profile = exact_client_record(path, digest, id)?;
        let enrollment = pinned_client(&profile)?;
        let raw = bootstrap::read_text(source, crate::descriptor::MAX_DOCUMENT, false)?;
        let (approval, report) = if promote {
            let p = enrollment.preview_promotion(&raw, now)?;
            (TrustApproval::Promote(bootstrap::PromotionApproval{
                expected_revision:p.expected_revision,snapshot_sha256:p.snapshot_sha256,
                document_sha256:p.document_sha256,next_identity_sha256:p.next_identity_sha256,
            }),format!("Плановый переход identity\nrevision {} -> {}\nТекущий fingerprint={}\nСледующий fingerprint={}\nOverlap ends={}\nСверьте новый fingerprint по доверенному каналу. Это не recovery после компрометации; удалённое владение ключом будет проверено до bearer при подключении.",
                p.expected_revision,p.next_revision,hex(p.current_identity_sha256),hex(p.next_identity_sha256),p.overlap_ends_at))
        } else {
            let p = enrollment.preview_recovery(&raw, now)?;
            (TrustApproval::Recover(bootstrap::RecoveryApproval{
                expected_revision:p.expected_revision,snapshot_sha256:p.snapshot_sha256,
                document_sha256:p.document_sha256,identity_sha256:p.identity_sha256,
            }),format!("Восстановление дескриптора под текущим закреплённым ключом\nrevision {} -> {}\nFingerprint={}\nИстёк={}; reference changed={}\nСмена identity запрещена.",
                p.expected_revision,p.next_revision,hex(p.identity_sha256),p.current_expired,p.reference_changed))
        };
        Ok(Self {
            source: source.to_owned(),
            approval,
            report,
        })
    }
    pub(crate) fn apply(
        self,
        path: &Path,
        digest: [u8; 32],
        id: &str,
        now: u64,
    ) -> Result<String, Error> {
        let profile = exact_client_record(path, digest, id)?;
        let enrollment = pinned_client(&profile)?;
        let raw = bootstrap::read_text(&self.source, crate::descriptor::MAX_DOCUMENT, false)?;
        match self.approval {
            TrustApproval::Recover(approval) => enrollment.recover(&raw, approval, now)?,
            TrustApproval::Promote(approval) => enrollment.promote(&raw, approval, now)?,
        }
        Ok("Trust store обновлён с CAS. TOML, bearer и OS proxy не изменены. Для проверки удалённого соединения запустите runtime отдельно.".into())
    }
}
