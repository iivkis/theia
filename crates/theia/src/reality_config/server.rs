//! Server-owned REALITY registration, issuance, rotation and recovery.
use super::*;
use crate::{
    config::{Inbound, RealityBinding},
    reference_health,
};

/// Same verified binding builder for registration and first-run creation.
pub(super) fn approved_server_inbound(
    r: &ServerRequest,
    now: u64,
) -> Result<
    (
        Inbound,
        reference_health::State,
        crate::reality_provision::Record,
    ),
    Error,
> {
    if r.listen.port() == 0 || r.grants.is_empty() || r.grants.len() > 256 {
        return Err(Error::Grant);
    }
    let state = reference_health::Store::new(&r.health)
        .map_err(|_| Error::Health)?
        .inspect()
        .map_err(|_| Error::Health)?;
    let record = crate::reality_provision::inspect_initial(
        &state,
        r.health_sha256,
        r.identity_sha256,
        &r.bundle,
        now,
    )?;
    let (host, port) = record.scope.endpoint.rsplit_once(':').ok_or(Error::Scope)?;
    if port.parse::<u16>().ok() != Some(r.listen.port()) {
        return Err(Error::Scope);
    }
    let inbound = Inbound {
        id: record.scope.inbound.clone(),
        path_prefix: None,
        security_mode: SecurityMode::SmartReality,
        reality: Some(RealityBinding {
            health_store: path_string(&r.health)?,
            bundle: path_string(&r.bundle)?,
            initial_health_sha256: r.health_sha256,
            identity_sha256: r.identity_sha256,
            manifest_sha256: record.manifest_sha256()?,
        }),
        allowed_user_ids: r.grants.clone(),
        h2_listen: r.listen.to_string(),
        quic_listen: r.listen.to_string(),
        server_name: host.to_owned(),
        tls_cert: String::new(),
        tls_key: String::new(),
    };
    Ok((inbound, state, record))
}

/// First configuration: no placeholder Own-TLS or usable default credential.
pub(crate) fn first_server_candidate(r: &ServerRequest, now: u64) -> Result<Config, Error> {
    use zeroize::Zeroizing;
    if r.grants.len() != 1 || !config::valid_id(&r.grants[0]) {
        return Err(Error::Grant);
    }
    let (inbound, _, _) = approved_server_inbound(r, now)?;
    let mut random = Zeroizing::new([0u8; 32]);
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut random[..])
        .map_err(|_| Error::Storage)?;
    let candidate = Config::Server(config::ServerDocument {
        schema_version: 1,
        management: config::Management {
            ipc: "auto".into(),
            log_level: "info".into(),
        },
        ui: config::Ui {
            language: "ru".into(),
        },
        server: config::ServerSettings {
            enabled: true,
            inbounds: vec![inbound],
            users: vec![config::User {
                id: r.grants[0].clone(),
                token_sha256: format!("{:x}", Sha256::digest(&random[..])),
                disabled: true,
            }],
            policy: config::ServerPolicy {
                routing: None,
                allow_private_ips: false,
                max_connections_per_user: 64,
                max_connections_total: 1024,
                connect_timeout_ms: 10000,
            },
        },
    });
    candidate.validate().map_err(|_| Error::Format)?;
    Ok(candidate)
}

fn exact_server_record(path: &Path, expected: [u8; 32], id: &str) -> Result<Inbound, Error> {
    path_string(path)?;
    let bytes = config::editor_bytes(path).map_err(|_| Error::Storage)?;
    let actual: [u8; 32] = Sha256::digest(&bytes).into();
    if actual != expected {
        return Err(Error::Approval);
    }
    let Config::Server(doc) =
        config::parse(std::str::from_utf8(&bytes).map_err(|_| Error::Format)?)
            .map_err(|_| Error::Format)?
    else {
        return Err(Error::Format);
    };
    let inbound = doc
        .server
        .inbounds
        .into_iter()
        .find(|i| i.id == id)
        .ok_or(Error::Scope)?;
    if inbound.security_mode != SecurityMode::SmartReality || inbound.reality.is_none() {
        return Err(Error::Format);
    }
    Ok(inbound)
}

pub(crate) fn runtime_status_command(
    path: &Path,
    expected: [u8; 32],
    id: &str,
) -> Result<crate::management::StatusCommand, Error> {
    let inbound = exact_server_record(path, expected, id)?;
    crate::management::StatusCommand::reality_status(
        id,
        inbound.reality.ok_or(Error::Format)?.manifest_sha256,
    )
    .map_err(|_| Error::Format)
}

/// Issue from the registered, rooted publication, never from an arbitrary
/// supplied signing key or unregistered bundle. This is a local operation.
pub(crate) fn registered_invitation(
    document: &config::ServerDocument,
    id: &str,
    credential: Option<(&str, &[u8; 32])>,
    now: u64,
) -> Result<bootstrap::Invitation, Error> {
    let inbound = document
        .server
        .inbounds
        .iter()
        .find(|i| i.id == id)
        .ok_or(Error::Scope)?;
    if !document.server.enabled || inbound.security_mode != SecurityMode::SmartReality {
        return Err(Error::Grant);
    }
    let binding = inbound.reality.as_ref().ok_or(Error::Format)?;
    let listen: SocketAddr = inbound.h2_listen.parse().map_err(|_| Error::Scope)?;
    let scope = crate::descriptor::Scope {
        inbound: id.into(),
        endpoint: format!("{}:{}", inbound.server_name, listen.port()),
    };
    let state = reference_health::Store::new(Path::new(&binding.health_store))
        .and_then(|s| s.inspect())
        .map_err(|_| Error::Health)?;
    let (publication, admission) = crate::reality_provision::capture_registered(
        Path::new(&binding.bundle),
        binding,
        &state,
        &scope,
        now,
    )?;
    // Prefer the active signer while it remains valid. The successor can
    // be used after expiration, but its fingerprint must be verified
    // independently by a new client just like any other enrollment.
    let active = publication.active();
    let material = if active.verified().check_time(now).is_ok() {
        active
    } else {
        publication.next().ok_or(Error::Descriptor)?
    };
    match credential {
        Some((user, bearer)) => bootstrap::Invitation::issued(
            material.identity(),
            material.signed(),
            document,
            user,
            bearer,
            &admission,
            now,
        ),
        None => bootstrap::Invitation::public(material.identity(), material.signed(), now),
    }
}

fn rotation_snapshot(
    path: &Path,
    expected: [u8; 32],
    id: &str,
    now: u64,
) -> Result<
    (
        PathBuf,
        crate::descriptor::Scope,
        crate::identity_publication::Status,
    ),
    Error,
> {
    let inbound = exact_server_record(path, expected, id)?;
    let binding = inbound.reality.as_ref().ok_or(Error::Format)?;
    let addr: SocketAddr = inbound.h2_listen.parse().map_err(|_| Error::Scope)?;
    let scope = crate::descriptor::Scope {
        inbound: id.to_owned(),
        endpoint: format!("{}:{}", inbound.server_name, addr.port()),
    };
    let state = reference_health::Store::new(Path::new(&binding.health_store))
        .and_then(|s| s.inspect())
        .map_err(|_| Error::Health)?;
    let directory = PathBuf::from(&binding.bundle);
    let (value, stamp) = crate::reality_provision::inspect_registered_snapshot(
        &directory, binding, &state, &scope, now,
    )?;
    state
        .validate_active(value.descriptor(), now)
        .map_err(|_| Error::Health)?;
    let publication =
        crate::identity_publication::Publication::new(&directory.join("publication.toml"))?;
    let status = publication.inspect(now)?;
    if status.snapshot_sha256 != stamp.publication {
        return Err(Error::Approval);
    }
    Ok((directory, scope, status))
}

pub(crate) struct ExpiryReview {
    approval: crate::identity_publication::ExpiredRecovery,
    directory: PathBuf,
    report: String,
}
impl ExpiryReview {
    pub(crate) fn report(&self) -> &str {
        &self.report
    }
    fn snapshot(
        path: &Path,
        digest: [u8; 32],
        id: &str,
        now: u64,
    ) -> Result<
        (
            PathBuf,
            reference_health::State,
            crate::reality_checkpoint::Stamp,
        ),
        Error,
    > {
        let inbound = exact_server_record(path, digest, id)?;
        let binding = inbound.reality.as_ref().ok_or(Error::Format)?;
        let addr: SocketAddr = inbound.h2_listen.parse().map_err(|_| Error::Scope)?;
        let scope = crate::descriptor::Scope {
            inbound: id.to_owned(),
            endpoint: format!("{}:{}", inbound.server_name, addr.port()),
        };
        let state = reference_health::Store::new(Path::new(&binding.health_store))
            .and_then(|s| s.inspect())
            .map_err(|_| Error::Health)?;
        let directory = PathBuf::from(&binding.bundle);
        let (_, stamp) = crate::reality_provision::inspect_registered_snapshot(
            &directory, binding, &state, &scope, now,
        )?;
        Ok((directory, state, stamp))
    }
    pub(crate) fn prepare(
        path: &Path,
        digest: [u8; 32],
        id: &str,
        now: u64,
    ) -> Result<Self, Error> {
        let (directory, state, stamp) = Self::snapshot(path, digest, id, now)?;
        let publication =
            crate::identity_publication::Publication::new(&directory.join("publication.toml"))?;
        let approval = publication.preview_expired(&state, now)?;
        if approval.publication_sha256 != stamp.publication
            || approval.health_sha256 != stamp.health
        {
            return Err(Error::Approval);
        }
        let report=format!("Восстановление истёкшей identity без смены ключа\nFingerprint={}\nrevision {} -> {}\nТребуется свежая проверка одобренного reference (до 60 с). Сверьте fingerprint. Старый signer не активируется. Клиенты с истёкшим descriptor требуют offline recovery; компрометация требует независимого enrollment.",
            hex(approval.identity_sha256),approval.previous_revision,approval.next_revision);
        Ok(Self {
            approval,
            directory,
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
        let (directory, state, stamp) = Self::snapshot(path, digest, id, now)?;
        if directory != self.directory
            || stamp.publication != self.approval.publication_sha256
            || stamp.health != self.approval.health_sha256
        {
            return Err(Error::Approval);
        }
        let publication =
            crate::identity_publication::Publication::new(&directory.join("publication.toml"))?;
        crate::reality_checkpoint::accept(&directory, stamp, now)?;
        publication.recover_expired(&state, self.approval, now)?;
        Ok("Новый дескриптор опубликован под тем же ключом. Runtime проверит новое поколение; истёкшие клиенты восстанавливаются отдельно.".into())
    }
}

pub(crate) struct RotationReview {
    directory: PathBuf,
    expected: [u8; 32],
    fingerprint: [u8; 32],
    identity: Option<crate::identity_tls::Identity>,
    report: String,
}
impl RotationReview {
    pub(crate) fn report(&self) -> &str {
        &self.report
    }
    pub(crate) fn prepare(
        path: &Path,
        digest: [u8; 32],
        id: &str,
        retire: bool,
        now: u64,
    ) -> Result<Self, Error> {
        let (directory, scope, status) = rotation_snapshot(path, digest, id, now)?;
        let (fingerprint, identity, report) = if retire {
            let ends = status.overlap_ends_at.ok_or(Error::Identity)?;
            let fingerprint = status.next_fingerprint.ok_or(Error::Identity)?;
            if now < ends {
                return Err(Error::Approval);
            }
            (fingerprint,None,format!("Отозвать старую identity после overlap.\nСтарый fingerprint={}\nНовый fingerprint={}\nОткрытые туннели не закрываются; пропустившие overlap клиенты требуют независимого enrollment.",
                hex(status.active_fingerprint),hex(fingerprint)))
        } else {
            if !status.valid_now || status.next_fingerprint.is_some() {
                return Err(Error::Approval);
            }
            let key =
                crate::identity_tls::Identity::generate(scope).map_err(|_| Error::Identity)?;
            let fingerprint = bootstrap::fingerprint(key.public_key());
            (fingerprint,Some(key),format!("Начать плановую ротацию identity (7 суток).\nТекущий fingerprint={}\nСледующий fingerprint={}\nОба ключа действуют в overlap; новый ключ пока только в памяти.",
                hex(status.active_fingerprint),hex(fingerprint)))
        };
        Ok(Self {
            directory,
            expected: status.snapshot_sha256,
            fingerprint,
            identity,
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
        let (directory, scope, status) = rotation_snapshot(path, digest, id, now)?;
        if directory != self.directory || status.snapshot_sha256 != self.expected {
            return Err(Error::Approval);
        }
        let publication =
            crate::identity_publication::Publication::new(&directory.join("publication.toml"))?;
        if let Some(identity) = self.identity {
            if identity.scope() != &scope || !status.valid_now || status.next_fingerprint.is_some()
            {
                return Err(Error::Approval);
            }
            let key_path = directory.join(format!("identity-{}.key", hex(self.fingerprint)));
            identity.save_new(&key_path).map_err(|e| match e {
                crate::identity_tls::Error::Indeterminate => Error::Indeterminate,
                _ => Error::Storage,
            })?;
            if let Err(error) =
                publication.begin_rotation(&key_path, self.expected, self.fingerprint, now)
            {
                // Definite failure: delete only the exact key created by
                // this operation. An uncertain publication keeps material.
                if error != Error::Indeterminate
                    && crate::identity_tls::Identity::load(&key_path, &scope)
                        .is_ok_and(|k| k.public_key() == identity.public_key())
                {
                    let _ = std::fs::remove_file(&key_path);
                }
                return Err(error);
            }
            Ok(
                "Ротация опубликована. Live worker перечитает bundle; проверьте runtime отдельно."
                    .into(),
            )
        } else {
            if status.next_fingerprint != Some(self.fingerprint) {
                return Err(Error::Approval);
            }
            publication.promote(self.expected, self.fingerprint, now)?;
            Ok("Старая identity отозвана в публикации; live worker применит новое поколение. Проверьте runtime.".into())
        }
    }
}
