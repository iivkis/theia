//! Offline, explicit provisioning commands. Never run a listener or alter
//! the current client/server config. Confidential links are file-only.
use crate::{
    config,
    reality_bootstrap::{self as bootstrap, Error, Invitation},
    reality_config, reference_health, CliError,
};
#[cfg(feature = "client-runtime")]
use crate::{
    config::{Transport, XhttpMode},
    descriptor::ClientPolicy,
    reality_bootstrap::Profile,
};
#[cfg(feature = "server-runtime")]
use crate::{descriptor::Scope, identity_tls::Identity};
use std::path::Path;

pub const HELP: &str = "REALITY provisioning candidate; runtime UNCHANGED. All paths absolute.\n\
theia reality registered-status --config PATH --id ID\n\
theia reality credential-refresh-preview --config PATH --id ID --invitation PATH\n\
theia reality credential-refresh-save --config PATH --id ID --invitation PATH --sha256 HEX --confirm\n\
theia reality register-server-preview --config PATH --health PATH --bundle DIRECTORY --health-sha256 HEX --identity-sha256 HEX --listen IP:PORT --grants ID,ID\n\
theia reality register-server-save --config PATH --health PATH --bundle DIRECTORY --health-sha256 HEX --identity-sha256 HEX --listen IP:PORT --grants ID,ID --sha256 HEX --confirm\n\
theia reality register-client-preview --config PATH --profile PATH --identity-sha256 HEX --id ID\n\
theia reality reenroll-preview --config PATH --profile NEW_PATH --identity-sha256 HEX --id ID\n\
theia reality reenroll-save --config PATH --profile NEW_PATH --identity-sha256 HEX --id ID --sha256 HEX --confirm-reenrollment\n\
theia reality register-client-save --config PATH --profile PATH --identity-sha256 HEX --id ID --sha256 HEX --confirm\n\
theia reality provision-preview --health PATH\n\
theia reality provision-inspect --health PATH --bundle DIRECTORY --health-sha256 HEX --identity-sha256 HEX\n\
theia reality provision-apply --health PATH --output NEW_DIRECTORY --health-sha256 HEX --confirm\n\
theia reality admission-new --inbound ID --endpoint HOST:PORT --key PATH --confirm\n\
theia reality admission-check --inbound ID --endpoint HOST:PORT --key PATH\n\
theia reality identity-new --inbound ID --endpoint HOST:PORT --key PATH --confirm\n\
theia reality descriptor-new --health PATH --key PATH --output PATH --confirm\n\
theia reality descriptor-refresh --health PATH --key PATH --previous PATH --output PATH --sha256 HEX --confirm\n\
theia reality invite-public --health PATH --key PATH --descriptor PATH --output PATH --confirm\n\
theia reality invite-issued --health PATH --key PATH --descriptor PATH --server PATH --user ID --token-file PATH --admission PATH --output PATH --confirm\n\
theia reality preview-import --invitation PATH\n\
theia reality import --invitation PATH --admission PATH --profile PATH --trust PATH --sha256 HEX --identity-sha256 HEX --confirm\n\
theia reality import --invitation PATH --admission PATH --profile PATH --trust PATH --sha256 HEX --identity-sha256 HEX --token-ref REF --confirm\n\
theia reality inspect --profile PATH\n\
theia reality promotion-preview --profile PATH --descriptor PATH\n\
theia reality promotion-apply --profile PATH --descriptor PATH --expected-revision N --snapshot-sha256 HEX --sha256 HEX --identity-sha256 HEX --confirm\n\
theia reality recovery-preview --profile PATH --descriptor PATH\n\
theia reality recovery-apply --profile PATH --descriptor PATH --expected-revision N --snapshot-sha256 HEX --sha256 HEX --identity-sha256 HEX --confirm\n\
theia reality publish-new --health PATH --key PATH --publication PATH --confirm\n\
theia reality publish-status --publication PATH\n\
theia reality publish-refresh --health PATH --publication PATH --sha256 HEX --confirm\n\
theia reality failover-preview --health PATH --publication PATH\n\
theia reality failover-apply --health PATH --publication PATH --sha256 HEX --health-sha256 HEX --reference N --confirm-recovery-plan\n\
theia reality rotation-stage --publication PATH --next-key PATH --sha256 HEX --identity-sha256 HEX --confirm\n\
theia reality rotation-promote --publication PATH --sha256 HEX --identity-sha256 HEX --confirm\n\
theia reality publish-export --publication PATH --output PATH --confirm\n\
theia reality successor-export --publication PATH --output PATH --confirm\n\
Identity SHA-256 must be obtained independently. Import never changes active profile, runtime or system proxy. Descriptor-refresh creates a new file; no automatic publication or reference switch.";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    #[cfg(feature = "client-runtime")]
    CredentialRefresh {
        config: String,
        id: String,
        invitation: String,
        approval: Option<[u8; 32]>,
    },
    RegisteredStatus {
        config: String,
        id: String,
    },
    RegisterConfig {
        config: String,
        request: reality_config::Request,
        approval: Option<[u8; 32]>,
    },
    #[cfg(feature = "server-runtime")]
    ProvisionPreview {
        health: String,
    },
    #[cfg(feature = "server-runtime")]
    ProvisionInspect {
        health: String,
        bundle: String,
        digest: [u8; 32],
        identity: [u8; 32],
    },
    #[cfg(feature = "server-runtime")]
    ProvisionApply {
        health: String,
        output: String,
        digest: [u8; 32],
    },
    #[cfg(feature = "server-runtime")]
    Admission {
        inbound: String,
        endpoint: String,
        key: String,
        create: bool,
    },
    #[cfg(feature = "server-runtime")]
    Identity {
        inbound: String,
        endpoint: String,
        key: String,
    },
    #[cfg(feature = "server-runtime")]
    NewDescriptor {
        health: String,
        key: String,
        output: String,
    },
    #[cfg(feature = "server-runtime")]
    Refresh {
        health: String,
        key: String,
        previous: String,
        output: String,
        digest: [u8; 32],
    },
    #[cfg(feature = "server-runtime")]
    Public {
        health: String,
        key: String,
        descriptor: String,
        output: String,
    },
    #[cfg(feature = "server-runtime")]
    Issued {
        health: String,
        key: String,
        descriptor: String,
        server: String,
        user: String,
        token: String,
        admission: String,
        output: String,
    },
    #[cfg(feature = "client-runtime")]
    Preview {
        invitation: String,
    },
    #[cfg(feature = "client-runtime")]
    Import {
        invitation: String,
        admission: String,
        profile: String,
        trust: String,
        digest: [u8; 32],
        identity: [u8; 32],
        token_ref: Option<String>,
    },
    #[cfg(feature = "client-runtime")]
    Inspect {
        profile: String,
    },
    #[cfg(feature = "client-runtime")]
    PromotionPreview {
        profile: String,
        descriptor: String,
    },
    #[cfg(feature = "client-runtime")]
    PromotionApply {
        profile: String,
        descriptor: String,
        approval: bootstrap::PromotionApproval,
    },
    #[cfg(feature = "client-runtime")]
    RecoveryPreview {
        profile: String,
        descriptor: String,
    },
    #[cfg(feature = "client-runtime")]
    RecoveryApply {
        profile: String,
        descriptor: String,
        revision: u64,
        snapshot: [u8; 32],
        digest: [u8; 32],
        identity: [u8; 32],
    },
    #[cfg(feature = "server-runtime")]
    PublishNew {
        health: String,
        key: String,
        publication: String,
    },
    #[cfg(feature = "server-runtime")]
    PublishStatus {
        publication: String,
    },
    #[cfg(feature = "server-runtime")]
    PublishRefresh {
        health: String,
        publication: String,
        digest: [u8; 32],
    },
    #[cfg(feature = "server-runtime")]
    FailoverPreview {
        health: String,
        publication: String,
    },
    #[cfg(feature = "server-runtime")]
    FailoverApply {
        health: String,
        publication: String,
        approval: crate::identity_publication::FailoverApproval,
    },
    #[cfg(feature = "server-runtime")]
    RotationStage {
        publication: String,
        next_key: String,
        digest: [u8; 32],
        identity: [u8; 32],
    },
    #[cfg(feature = "server-runtime")]
    RotationPromote {
        publication: String,
        digest: [u8; 32],
        identity: [u8; 32],
    },
    #[cfg(feature = "server-runtime")]
    PublishExport {
        publication: String,
        output: String,
        successor: bool,
    },
}

fn path(raw: &str) -> Result<String, CliError> {
    if !crate::bounded_input::explicit_file_path(Path::new(raw)) {
        return Err(CliError::InvalidConfigPath);
    }
    Ok(raw.to_owned())
}
fn hash(raw: &str) -> Result<[u8; 32], CliError> {
    crate::parse_restart_digest(raw).ok_or(CliError::InvalidArguments)
}
fn hex(bytes: [u8; 32]) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

fn registration_approval(kind: &str, tail: &[&str]) -> Result<Option<[u8; 32]>, CliError> {
    match (kind, tail) {
        ("register-server-preview" | "register-client-preview", []) => Ok(None),
        ("register-server-save" | "register-client-save", ["--sha256", digest, "--confirm"]) => {
            Ok(Some(hash(digest)?))
        }
        _ => Err(CliError::InvalidArguments),
    }
}

pub(crate) fn parse(args: &[&str]) -> Result<Command, CliError> {
    Ok(match args {
        #[cfg(feature = "client-runtime")]
        [kind @ ("credential-refresh-preview" | "credential-refresh-save"), "--config", c, "--id", id, "--invitation", i, tail @ ..]
            if config::valid_id(id) =>
        {
            let approval = match (*kind, tail) {
                ("credential-refresh-preview", []) => None,
                ("credential-refresh-save", ["--sha256", digest, "--confirm"]) => {
                    Some(hash(digest)?)
                }
                _ => return Err(CliError::InvalidArguments),
            };
            Command::CredentialRefresh {
                config: path(c)?,
                id: (*id).to_owned(),
                invitation: path(i)?,
                approval,
            }
        }
        ["registered-status", "--config", c, "--id", id] if config::valid_id(id) => {
            Command::RegisteredStatus {
                config: path(c)?,
                id: (*id).to_owned(),
            }
        }
        #[cfg(feature = "server-runtime")]
        [kind @ ("register-server-preview" | "register-server-save"), "--config", c, "--health", h, "--bundle", b, "--health-sha256", d, "--identity-sha256", i, "--listen", listen, "--grants", grants, tail @ ..] =>
        {
            let listen: std::net::SocketAddr =
                listen.parse().map_err(|_| CliError::InvalidArguments)?;
            let grants: Vec<String> = grants.split(',').map(str::to_owned).collect();
            if listen.port() == 0
                || grants.len() > 256
                || grants.iter().any(|id| !config::valid_id(id))
            {
                return Err(CliError::InvalidArguments);
            }
            Command::RegisterConfig {
                config: path(c)?,
                request: reality_config::Request::Server(reality_config::ServerRequest {
                    health: path(h)?.into(),
                    bundle: path(b)?.into(),
                    health_sha256: hash(d)?,
                    identity_sha256: hash(i)?,
                    listen,
                    grants,
                }),
                approval: registration_approval(kind, tail)?,
            }
        }
        #[cfg(feature = "client-runtime")]
        [kind @ ("register-client-preview" | "register-client-save"), "--config", c, "--profile", p, "--identity-sha256", i, "--id", id, tail @ ..]
            if config::valid_id(id) =>
        {
            Command::RegisterConfig {
                config: path(c)?,
                request: reality_config::Request::Client(reality_config::ClientRequest {
                    enrollment: path(p)?.into(),
                    identity_sha256: hash(i)?,
                    id: (*id).to_owned(),
                }),
                approval: registration_approval(kind, tail)?,
            }
        }
        #[cfg(feature = "client-runtime")]
        [kind @ ("reenroll-preview" | "reenroll-save"), "--config", c, "--profile", p, "--identity-sha256", i, "--id", id, tail @ ..]
            if config::valid_id(id) =>
        {
            let approval = match (*kind, tail) {
                ("reenroll-preview", []) => None,
                ("reenroll-save", ["--sha256", digest, "--confirm-reenrollment"]) => {
                    Some(hash(digest)?)
                }
                _ => return Err(CliError::InvalidArguments),
            };
            Command::RegisterConfig {
                config: path(c)?,
                request: reality_config::Request::Reenroll(reality_config::ClientRequest {
                    enrollment: path(p)?.into(),
                    identity_sha256: hash(i)?,
                    id: (*id).to_owned(),
                }),
                approval,
            }
        }
        #[cfg(feature = "server-runtime")]
        ["provision-preview", "--health", h] => Command::ProvisionPreview { health: path(h)? },
        #[cfg(feature = "server-runtime")]
        ["provision-inspect", "--health", h, "--bundle", b, "--health-sha256", d, "--identity-sha256", i] => {
            Command::ProvisionInspect {
                health: path(h)?,
                bundle: path(b)?,
                digest: hash(d)?,
                identity: hash(i)?,
            }
        }
        #[cfg(feature = "server-runtime")]
        ["provision-apply", "--health", h, "--output", o, "--health-sha256", d, "--confirm"] => {
            Command::ProvisionApply {
                health: path(h)?,
                output: path(o)?,
                digest: hash(d)?,
            }
        }
        #[cfg(feature = "server-runtime")]
        ["admission-new", "--inbound", i, "--endpoint", e, "--key", k, "--confirm"]
            if config::valid_id(i) && config::valid_remote(e) =>
        {
            Command::Admission {
                inbound: (*i).into(),
                endpoint: (*e).into(),
                key: path(k)?,
                create: true,
            }
        }
        #[cfg(feature = "server-runtime")]
        ["admission-check", "--inbound", i, "--endpoint", e, "--key", k]
            if config::valid_id(i) && config::valid_remote(e) =>
        {
            Command::Admission {
                inbound: (*i).into(),
                endpoint: (*e).into(),
                key: path(k)?,
                create: false,
            }
        }
        #[cfg(feature = "server-runtime")]
        ["identity-new", "--inbound", i, "--endpoint", e, "--key", k, "--confirm"]
            if config::valid_id(i) && config::valid_remote(e) =>
        {
            Command::Identity {
                inbound: (*i).into(),
                endpoint: (*e).into(),
                key: path(k)?,
            }
        }
        #[cfg(feature = "server-runtime")]
        ["descriptor-new", "--health", h, "--key", k, "--output", o, "--confirm"] => {
            Command::NewDescriptor {
                health: path(h)?,
                key: path(k)?,
                output: path(o)?,
            }
        }
        #[cfg(feature = "server-runtime")]
        ["descriptor-refresh", "--health", h, "--key", k, "--previous", p, "--output", o, "--sha256", d, "--confirm"] => {
            Command::Refresh {
                health: path(h)?,
                key: path(k)?,
                previous: path(p)?,
                output: path(o)?,
                digest: hash(d)?,
            }
        }
        #[cfg(feature = "server-runtime")]
        ["invite-public", "--health", h, "--key", k, "--descriptor", d, "--output", o, "--confirm"] => {
            Command::Public {
                health: path(h)?,
                key: path(k)?,
                descriptor: path(d)?,
                output: path(o)?,
            }
        }
        #[cfg(feature = "server-runtime")]
        ["invite-issued", "--health", h, "--key", k, "--descriptor", d, "--server", s, "--user", u, "--token-file", t, "--admission", a, "--output", o, "--confirm"]
            if config::valid_id(u) =>
        {
            Command::Issued {
                health: path(h)?,
                key: path(k)?,
                descriptor: path(d)?,
                server: path(s)?,
                user: (*u).into(),
                token: path(t)?,
                admission: path(a)?,
                output: path(o)?,
            }
        }
        #[cfg(feature = "client-runtime")]
        ["preview-import", "--invitation", i] => Command::Preview {
            invitation: path(i)?,
        },
        #[cfg(feature = "client-runtime")]
        ["import", "--invitation", i, "--admission", a, "--profile", p, "--trust", t, "--sha256", d, "--identity-sha256", k, "--confirm"] => {
            Command::Import {
                invitation: path(i)?,
                admission: path(a)?,
                profile: path(p)?,
                trust: path(t)?,
                digest: hash(d)?,
                identity: hash(k)?,
                token_ref: None,
            }
        }
        #[cfg(feature = "client-runtime")]
        ["import", "--invitation", i, "--admission", a, "--profile", p, "--trust", t, "--sha256", d, "--identity-sha256", k, "--token-ref", r, "--confirm"]
            if config::valid_secret_ref(r) =>
        {
            Command::Import {
                invitation: path(i)?,
                admission: path(a)?,
                profile: path(p)?,
                trust: path(t)?,
                digest: hash(d)?,
                identity: hash(k)?,
                token_ref: Some((*r).to_owned()),
            }
        }
        #[cfg(feature = "client-runtime")]
        ["inspect", "--profile", p] => Command::Inspect { profile: path(p)? },
        #[cfg(feature = "client-runtime")]
        ["promotion-preview", "--profile", p, "--descriptor", d] => Command::PromotionPreview {
            profile: path(p)?,
            descriptor: path(d)?,
        },
        #[cfg(feature = "client-runtime")]
        ["promotion-apply", "--profile", p, "--descriptor", d, "--expected-revision", r, "--snapshot-sha256", s, "--sha256", h, "--identity-sha256", i, "--confirm"] => {
            Command::PromotionApply {
                profile: path(p)?,
                descriptor: path(d)?,
                approval: bootstrap::PromotionApproval {
                    expected_revision: crate::expected_revision(r)?,
                    snapshot_sha256: hash(s)?,
                    document_sha256: hash(h)?,
                    next_identity_sha256: hash(i)?,
                },
            }
        }
        #[cfg(feature = "client-runtime")]
        ["recovery-preview", "--profile", p, "--descriptor", d] => Command::RecoveryPreview {
            profile: path(p)?,
            descriptor: path(d)?,
        },
        #[cfg(feature = "client-runtime")]
        ["recovery-apply", "--profile", p, "--descriptor", d, "--expected-revision", r, "--snapshot-sha256", s, "--sha256", h, "--identity-sha256", i, "--confirm"] => {
            Command::RecoveryApply {
                profile: path(p)?,
                descriptor: path(d)?,
                revision: crate::expected_revision(r)?,
                snapshot: hash(s)?,
                digest: hash(h)?,
                identity: hash(i)?,
            }
        }
        #[cfg(feature = "server-runtime")]
        ["publish-new", "--health", h, "--key", k, "--publication", p, "--confirm"] => {
            Command::PublishNew {
                health: path(h)?,
                key: path(k)?,
                publication: path(p)?,
            }
        }
        #[cfg(feature = "server-runtime")]
        ["publish-status", "--publication", p] => Command::PublishStatus {
            publication: path(p)?,
        },
        #[cfg(feature = "server-runtime")]
        ["publish-refresh", "--health", h, "--publication", p, "--sha256", d, "--confirm"] => {
            Command::PublishRefresh {
                health: path(h)?,
                publication: path(p)?,
                digest: hash(d)?,
            }
        }
        #[cfg(feature = "server-runtime")]
        ["failover-preview", "--health", h, "--publication", p] => Command::FailoverPreview {
            health: path(h)?,
            publication: path(p)?,
        },
        #[cfg(feature = "server-runtime")]
        ["failover-apply", "--health", h, "--publication", p, "--sha256", d, "--health-sha256", e, "--reference", r, "--confirm-recovery-plan"] =>
        {
            let selected_reference = match *r {
                "0" => 0,
                "1" => 1,
                "2" => 2,
                _ => return Err(CliError::InvalidArguments),
            };
            Command::FailoverApply {
                health: path(h)?,
                publication: path(p)?,
                approval: crate::identity_publication::FailoverApproval {
                    publication_sha256: hash(d)?,
                    health_sha256: hash(e)?,
                    selected_reference,
                },
            }
        }
        #[cfg(feature = "server-runtime")]
        ["rotation-stage", "--publication", p, "--next-key", k, "--sha256", d, "--identity-sha256", i, "--confirm"] => {
            Command::RotationStage {
                publication: path(p)?,
                next_key: path(k)?,
                digest: hash(d)?,
                identity: hash(i)?,
            }
        }
        #[cfg(feature = "server-runtime")]
        ["rotation-promote", "--publication", p, "--sha256", d, "--identity-sha256", i, "--confirm"] => {
            Command::RotationPromote {
                publication: path(p)?,
                digest: hash(d)?,
                identity: hash(i)?,
            }
        }
        #[cfg(feature = "server-runtime")]
        [kind @ ("publish-export" | "successor-export"), "--publication", p, "--output", o, "--confirm"] => {
            Command::PublishExport {
                publication: path(p)?,
                output: path(o)?,
                successor: *kind == "successor-export",
            }
        }
        _ => return Err(CliError::InvalidArguments),
    })
}

#[cfg(feature = "server-runtime")]
fn material(health: &str, key: &str) -> Result<(reference_health::State, Identity), Error> {
    let state = reference_health::Store::new(Path::new(health))
        .map_err(|_| Error::Health)?
        .inspect()
        .map_err(|_| Error::Health)?;
    let scope = Scope {
        inbound: state.plan().inbound.clone(),
        endpoint: state.plan().endpoint.clone(),
    };
    let identity = Identity::load(Path::new(key), &scope).map_err(|_| Error::Identity)?;
    Ok((state, identity))
}

#[cfg(feature = "server-runtime")]
fn publish(output: &str, raw: &str) -> Result<String, Error> {
    bootstrap::create_text(Path::new(output), raw)?;
    Ok(format!(
        "Local candidate saved; runtime UNCHANGED\ndocument_sha256={}",
        hex(bootstrap::digest(raw))
    ))
}

#[cfg(feature = "server-runtime")]
fn publication_status(
    publication: &crate::identity_publication::Publication,
    now: u64,
) -> Result<String, Error> {
    let status = publication.inspect(now)?;
    let next = status
        .next_fingerprint
        .map(hex)
        .unwrap_or_else(|| "none".into());
    let ends = status
        .overlap_ends_at
        .map(|value| value.to_string())
        .unwrap_or_else(|| "none".into());
    Ok(format!("Local publication; runtime UNCHANGED\ngeneration={}\nrevision={}\nactive_reference={}\nvalid_now={}\nidentity_sha256={}\nnext_identity_sha256={}\noverlap_ends_at={}\nplan_sha256={}\nsnapshot_sha256={}",
        status.generation, status.revision, status.active_reference, status.valid_now, hex(status.active_fingerprint), next, ends, hex(status.plan_sha256), hex(status.snapshot_sha256)))
}

pub fn run(command: Command) -> Result<String, Error> {
    run_product(command, None)
}

pub(crate) fn run_product(command: Command, role: Option<crate::Role>) -> Result<String, Error> {
    // Registration is the only shared command carrying role-specific material.
    // Reject a directly constructed foreign request before opening any file.
    if let Command::RegisterConfig { request, .. } = &command {
        let request_role = request.role();
        if !request_role.compiled() || role.is_some_and(|role| role != request_role) {
            return Err(Error::Format);
        }
    }
    let now = reference_health::unix_now().map_err(|_| Error::Clock)?;
    match command {
        #[cfg(feature = "client-runtime")]
        Command::CredentialRefresh {
            config,
            id,
            invitation,
            approval,
        } => {
            let path = Path::new(&config);
            let source = Path::new(&invitation);
            if let Some(expected) = approval {
                reality_config::save_credential_refresh(path, &id, source, expected, now)?;
                Ok(
                    "Credential saved; trust unchanged; runtime UNCHANGED; explicit Apply required"
                        .into(),
                )
            } else {
                let (digest, revision) =
                    reality_config::preview_credential_refresh(path, &id, source, now)?;
                Ok(format!("Credential-only refresh; profile={id}\nrevision={revision}\ntrust unchanged; runtime UNCHANGED\napproval_sha256={}", hex(digest)))
            }
        }
        Command::RegisteredStatus { config, id } => {
            reality_config::registered_status_for_role(Path::new(&config), &id, now, role)
        }
        Command::RegisterConfig {
            config,
            request,
            approval,
        } => {
            if let Some(expected) = approval {
                reality_config::apply(Path::new(&config), &request, expected, now)?;
                Ok(
                    "REALITY record saved; runtime UNCHANGED; activation requires separate preflight/Apply"
                        .into(),
                )
            } else {
                let preview = reality_config::prepare(Path::new(&config), &request, now)?;
                Ok(format!(
                    "{}\napproval_sha256={}",
                    preview.report(),
                    hex(preview.approval_sha256())
                ))
            }
        }
        #[cfg(feature = "server-runtime")]
        Command::ProvisionInspect {
            health,
            bundle,
            digest,
            identity,
        } => {
            let state = reference_health::Store::new(Path::new(&health))
                .map_err(|_| Error::Health)?
                .inspect()
                .map_err(|_| Error::Health)?;
            let record = crate::reality_provision::inspect_initial(
                &state,
                digest,
                identity,
                Path::new(&bundle),
                now,
            )?;
            Ok(format!("Initial bundle verified; runtime UNCHANGED\nidentity_sha256={}\npublication_sha256={}", hex(record.identity_sha256), hex(record.publication_sha256)))
        }
        #[cfg(feature = "server-runtime")]
        Command::ProvisionPreview { health } => {
            let state = reference_health::Store::new(Path::new(&health))
                .map_err(|_| Error::Health)?
                .inspect()
                .map_err(|_| Error::Health)?;
            let preview = crate::reality_provision::preview(&state, now)?;
            Ok(format!("Initial provisioning preview; runtime UNCHANGED\nhealth_sha256={}\nplan_sha256={}\n{}", hex(preview.health_sha256), hex(preview.plan_sha256), state.plan().preview().map_err(|_| Error::Health)?))
        }
        #[cfg(feature = "server-runtime")]
        Command::ProvisionApply {
            health,
            output,
            digest,
        } => {
            let state = reference_health::Store::new(Path::new(&health))
                .map_err(|_| Error::Health)?
                .inspect()
                .map_err(|_| Error::Health)?;
            let record = crate::reality_provision::create(&state, digest, Path::new(&output), now)?;
            Ok(format!("Private candidate bundle created; runtime UNCHANGED\nidentity_sha256={}\npublication_sha256={}", hex(record.identity_sha256), hex(record.publication_sha256)))
        }
        #[cfg(feature = "server-runtime")]
        Command::Admission {
            inbound,
            endpoint,
            key,
            create,
        } => {
            let scope = Scope { inbound, endpoint };
            if create {
                let secret =
                    crate::reality_admission::Secret::generate().map_err(|_| Error::Identity)?;
                secret
                    .save_new(&scope, Path::new(&key))
                    .map_err(|error| match error {
                        crate::reality_admission::Error::Indeterminate => Error::Indeterminate,
                        _ => Error::Storage,
                    })?;
                Ok("Private admission material saved; runtime UNCHANGED. Transfer only through a protected channel.".into())
            } else {
                crate::reality_admission::Secret::load(&scope, Path::new(&key))
                    .map_err(|_| Error::Identity)?;
                Ok("Private admission material matches inbound scope; runtime UNCHANGED".into())
            }
        }
        #[cfg(feature = "client-runtime")]
        Command::PromotionPreview {
            profile,
            descriptor,
        } => {
            let profile = Profile::read(Path::new(&profile))?;
            let raw = bootstrap::read_text(
                Path::new(&descriptor),
                crate::descriptor::MAX_DOCUMENT,
                false,
            )?;
            let preview = profile.preview_promotion(&raw, now)?;
            Ok(format!("Identity promotion preview; runtime UNCHANGED\nexpected_revision={}\nnext_revision={}\ncurrent_identity_sha256={}\nnext_identity_sha256={}\nsnapshot_sha256={}\ndocument_sha256={}\noverlap_ends_at={}\nIndependently confirm successor identity; this is not compromise recovery.",
                preview.expected_revision, preview.next_revision, hex(preview.current_identity_sha256),
                hex(preview.next_identity_sha256), hex(preview.snapshot_sha256),
                hex(preview.document_sha256), preview.overlap_ends_at))
        }
        #[cfg(feature = "client-runtime")]
        Command::PromotionApply {
            profile,
            descriptor,
            approval,
        } => {
            let profile = Profile::read(Path::new(&profile))?;
            let raw = bootstrap::read_text(
                Path::new(&descriptor),
                crate::descriptor::MAX_DOCUMENT,
                false,
            )?;
            profile.promote(&raw, approval, now)?;
            Ok("Identity trust promoted; credentials, profile and runtime UNCHANGED".into())
        }
        #[cfg(feature = "client-runtime")]
        Command::RecoveryPreview {
            profile,
            descriptor,
        } => {
            let profile = Profile::read(Path::new(&profile))?;
            let raw = bootstrap::read_text(
                Path::new(&descriptor),
                crate::descriptor::MAX_DOCUMENT,
                false,
            )?;
            let preview = profile.preview_recovery(&raw, now)?;
            Ok(format!("Offline recovery preview; runtime UNCHANGED\nexpected_revision={}\nnext_revision={}\ncurrent_expired={}\nreference_changed={}\nsnapshot_sha256={}\ndocument_sha256={}\nidentity_sha256={}\nConfirm the fingerprint independently. This cannot recover a compromised or retired identity.",
                preview.expected_revision, preview.next_revision, preview.current_expired, preview.reference_changed, hex(preview.snapshot_sha256), hex(preview.document_sha256), hex(preview.identity_sha256)))
        }
        #[cfg(feature = "client-runtime")]
        Command::RecoveryApply {
            profile,
            descriptor,
            revision,
            snapshot,
            digest,
            identity,
        } => {
            let profile = Profile::read(Path::new(&profile))?;
            let raw = bootstrap::read_text(
                Path::new(&descriptor),
                crate::descriptor::MAX_DOCUMENT,
                false,
            )?;
            profile.recover(
                &raw,
                bootstrap::RecoveryApproval {
                    snapshot_sha256: snapshot,
                    expected_revision: revision,
                    document_sha256: digest,
                    identity_sha256: identity,
                },
                now,
            )?;
            Ok("Trust snapshot recovered; profile, credentials and runtime UNCHANGED".into())
        }
        #[cfg(feature = "server-runtime")]
        Command::PublishNew {
            health,
            key,
            publication,
        } => {
            let state = reference_health::Store::new(Path::new(&health))
                .map_err(|_| Error::Health)?
                .inspect()
                .map_err(|_| Error::Health)?;
            let publication =
                crate::identity_publication::Publication::new(Path::new(&publication))?;
            publication.initialize(&state, Path::new(&key), now)?;
            publication_status(&publication, now)
        }
        #[cfg(feature = "server-runtime")]
        Command::PublishStatus { publication } => publication_status(
            &crate::identity_publication::Publication::new(Path::new(&publication))?,
            now,
        ),
        #[cfg(feature = "server-runtime")]
        Command::PublishRefresh {
            health,
            publication,
            digest,
        } => {
            let state = reference_health::Store::new(Path::new(&health))
                .map_err(|_| Error::Health)?
                .inspect()
                .map_err(|_| Error::Health)?;
            let publication =
                crate::identity_publication::Publication::new(Path::new(&publication))?;
            publication.refresh(&state, digest, now)?;
            publication_status(&publication, now)
        }
        #[cfg(feature = "server-runtime")]
        Command::FailoverPreview {
            health,
            publication,
        } => {
            let state = reference_health::Store::new(Path::new(&health))
                .map_err(|_| Error::Health)?
                .inspect()
                .map_err(|_| Error::Health)?;
            let publication =
                crate::identity_publication::Publication::new(Path::new(&publication))?;
            let preview = publication.preview_failover(&state, now)?;
            Ok(format!("Offline failover preview; runtime UNCHANGED\ncurrent_reference={}\nselected_reference={}\nnext_revision={}\npublication_sha256={}\nhealth_sha256={}\nRequires explicit confirmed recovery plan for all existing clients; export the updated signed document and distribute it through authenticated recovery. Evidence must be at most 60s old.",
                preview.current_reference, preview.selected_reference, preview.next_revision, hex(preview.publication_sha256), hex(preview.health_sha256)))
        }
        #[cfg(feature = "server-runtime")]
        Command::FailoverApply {
            health,
            publication,
            approval,
        } => {
            let state = reference_health::Store::new(Path::new(&health))
                .map_err(|_| Error::Health)?
                .inspect()
                .map_err(|_| Error::Health)?;
            let publication =
                crate::identity_publication::Publication::new(Path::new(&publication))?;
            publication.apply_failover(&state, approval, now)?;
            publication_status(&publication, now)
        }
        #[cfg(feature = "server-runtime")]
        Command::RotationStage {
            publication,
            next_key,
            digest,
            identity,
        } => {
            let publication =
                crate::identity_publication::Publication::new(Path::new(&publication))?;
            publication.begin_rotation(Path::new(&next_key), digest, identity, now)?;
            publication_status(&publication, now)
        }
        #[cfg(feature = "server-runtime")]
        Command::RotationPromote {
            publication,
            digest,
            identity,
        } => {
            let publication =
                crate::identity_publication::Publication::new(Path::new(&publication))?;
            publication.promote(digest, identity, now)?;
            publication_status(&publication, now)
        }
        #[cfg(feature = "server-runtime")]
        Command::PublishExport {
            publication,
            output,
            successor,
        } => {
            let publication =
                crate::identity_publication::Publication::new(Path::new(&publication))?;
            let (current, next) = publication.documents(now)?;
            publish(
                &output,
                if successor {
                    next.as_deref().ok_or(Error::Identity)?
                } else {
                    &current
                },
            )
        }
        #[cfg(feature = "server-runtime")]
        Command::Identity {
            inbound,
            endpoint,
            key,
        } => {
            let identity =
                Identity::generate(Scope { inbound, endpoint }).map_err(|_| Error::Identity)?;
            identity.save_new(Path::new(&key)).map_err(|e| match e {
                crate::identity_tls::Error::Indeterminate => Error::Indeterminate,
                _ => Error::Identity,
            })?;
            Ok(format!(
                "Identity saved; runtime UNCHANGED\nidentity_sha256={}",
                hex(bootstrap::fingerprint(identity.public_key()))
            ))
        }
        #[cfg(feature = "server-runtime")]
        Command::NewDescriptor {
            health,
            key,
            output,
        } => {
            let (state, identity) = material(&health, &key)?;
            publish(
                &output,
                &bootstrap::initial_descriptor(&state, &identity, now)?,
            )
        }
        #[cfg(feature = "server-runtime")]
        Command::Refresh {
            health,
            key,
            previous,
            output,
            digest,
        } => {
            let (state, identity) = material(&health, &key)?;
            let old =
                bootstrap::read_text(Path::new(&previous), crate::descriptor::MAX_DOCUMENT, false)?;
            if bootstrap::digest(&old) != digest {
                return Err(Error::Approval);
            }
            publish(
                &output,
                &bootstrap::refresh_descriptor(&state, &identity, &old, now)?,
            )
        }
        #[cfg(feature = "server-runtime")]
        Command::Public {
            health,
            key,
            descriptor,
            output,
        } => {
            let (state, identity) = material(&health, &key)?;
            let raw = bootstrap::read_text(
                Path::new(&descriptor),
                crate::descriptor::MAX_DOCUMENT,
                false,
            )?;
            bootstrap::validate_publication(&state, &identity, &raw, now)?;
            let invite = Invitation::public(&identity, &raw, now)?;
            publish(&output, &invite.encode()?)
        }
        #[cfg(feature = "server-runtime")]
        Command::Issued {
            health,
            key,
            descriptor,
            server,
            user,
            token,
            admission,
            output,
        } => {
            let (state, identity) = material(&health, &key)?;
            let raw = bootstrap::read_text(
                Path::new(&descriptor),
                crate::descriptor::MAX_DOCUMENT,
                false,
            )?;
            bootstrap::validate_publication(&state, &identity, &raw, now)?;
            let config::Config::Server(document) =
                config::read_file(Path::new(&server)).map_err(|_| Error::Grant)?
            else {
                return Err(Error::Grant);
            };
            let token = bootstrap::read_credential(Path::new(&token))?;
            let admission =
                crate::reality_admission::Secret::load(identity.scope(), Path::new(&admission))
                    .map_err(|_| Error::Credential)?;
            let invite =
                Invitation::issued(&identity, &raw, &document, &user, &token, &admission, now)?;
            // Independently supplied offline material must match the actual
            // registered inbound, including its admission secret and signer.
            // Otherwise a syntactically valid key may never authenticate.
            use subtle::ConstantTimeEq;
            let registered = reality_config::registered_invitation(
                &document,
                &identity.scope().inbound,
                Some((&user, &token)),
                now,
            )
            .map_err(|_| Error::Grant)?;
            let encoded = invite.encode()?;
            let expected = registered.encode()?;
            if !bool::from(encoded.as_bytes().ct_eq(expected.as_bytes())) {
                return Err(Error::Approval);
            }
            publish(&output, &encoded)
        }
        #[cfg(feature = "client-runtime")]
        Command::Preview { invitation } => {
            let uri = bootstrap::read_text(Path::new(&invitation), bootstrap::MAX_URI, true)?;
            let invite = Invitation::decode(&uri, now)?;
            Ok(format!(
                "{}\ndocument_sha256={}",
                invite.preview(now)?,
                hex(bootstrap::digest(&uri))
            ))
        }
        #[cfg(feature = "client-runtime")]
        Command::Import {
            invitation,
            admission,
            profile,
            trust,
            digest,
            identity,
            token_ref,
        } => {
            let uri = bootstrap::read_text(Path::new(&invitation), bootstrap::MAX_URI, true)?;
            bootstrap::import(
                &uri,
                bootstrap::ImportApproval {
                    document_sha256: digest,
                    identity_sha256: identity,
                },
                Path::new(&profile),
                Path::new(&trust),
                bootstrap::EnrollmentMaterial {
                    admission_path: Path::new(&admission),
                    expected_admission: None,
                    external_token: token_ref.as_deref(),
                },
                ClientPolicy {
                    transport: Transport::Auto,
                    xhttp_mode: XhttpMode::Auto,
                },
                now,
            )?;
            Ok("Enrollment saved; runtime UNCHANGED".into())
        }
        #[cfg(feature = "client-runtime")]
        Command::Inspect { profile } => {
            let value = Profile::read(Path::new(&profile))?.load(now)?;
            let d = value.descriptor();
            let modes = value.effective_modes();
            Ok(format!("Enrollment valid; runtime UNCHANGED\nrevision={}\nidentity_sha256={}\nh2={}\nh3={}\nstream_one={}\nstream_up={}",
                d.revision, hex(bootstrap::fingerprint(value.signer())), modes.h2, modes.h3, modes.stream_one, modes.stream_up))
        }
    }
}

#[cfg(all(test, feature = "client-runtime", feature = "server-runtime"))]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "theia-reality-cli-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&dir).unwrap();
            Self(dir)
        }
        fn file(&self, name: &str) -> String {
            self.0.join(name).to_str().unwrap().into()
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn invoke(args: &[&str]) -> Result<String, Error> {
        run(parse(args).map_err(|_| Error::Format)?)
    }
    fn field<'a>(output: &'a str, key: &str) -> &'a str {
        output
            .lines()
            .find_map(|line| {
                line.split_once('=')
                    .filter(|(name, _)| *name == key)
                    .map(|(_, value)| value)
            })
            .unwrap()
    }
    fn health(dir: &Scratch) -> String {
        let health = dir.file("health.toml");
        let now = reference_health::unix_now().unwrap();
        let state = reference_health::State::new(
            reference_health::Plan {
                schema_version: 1,
                inbound: "edge".into(),
                endpoint: "edge.example.org:443".into(),
                own_ips: vec!["93.184.216.1".parse().unwrap()],
                references: vec![reference_health::Target {
                    server_name: "reference.example.org".into(),
                    address: "93.184.216.2:443".parse().unwrap(),
                }],
            },
            vec![reference_health::Evidence {
                h2_status: Some(200),
                h3_status: None,
            }],
            now,
        )
        .unwrap();
        reference_health::Store::new(Path::new(&health))
            .unwrap()
            .enroll(&state)
            .unwrap();
        health
    }

    #[test]
    fn credential_refresh_save_requires_exact_confirmation() {
        let dir = Scratch::new();
        let c = dir.file("client.toml");
        let i = dir.file("invitation");
        let digest = "01".repeat(32);
        let prefix = [
            "credential-refresh-save",
            "--config",
            c.as_str(),
            "--id",
            "client",
            "--invitation",
            i.as_str(),
        ];
        assert!(parse(&prefix).is_err());
        let args = [prefix.as_slice(), &["--sha256", &digest, "--confirm"]].concat();
        assert!(matches!(
            parse(&args),
            Ok(Command::CredentialRefresh {
                approval: Some(_),
                ..
            })
        ));
        let mut preview = prefix;
        preview[0] = "credential-refresh-preview";
        assert!(matches!(
            parse(&preview),
            Ok(Command::CredentialRefresh { approval: None, .. })
        ));
    }

    #[test]
    fn offline_cli_provisions_enrollment_and_never_overwrites_or_implicitly_applies() {
        let dir = Scratch::new();
        let h = health(&dir);
        let k = dir.file("identity.key");
        let d = dir.file("descriptor");
        let i = dir.file("invitation");
        let p = dir.file("profile.toml");
        let t = dir.file("trust.toml");
        let admission = dir.file("admission.key");
        invoke(&[
            "admission-new",
            "--inbound",
            "edge",
            "--endpoint",
            "edge.example.org:443",
            "--key",
            &admission,
            "--confirm",
        ])
        .unwrap();
        let a = [
            "identity-new",
            "--inbound",
            "edge",
            "--endpoint",
            "edge.example.org:443",
            "--key",
            &k,
            "--confirm",
        ];
        let identity = invoke(&a).unwrap();
        let fingerprint = field(&identity, "identity_sha256");
        assert_eq!(fingerprint.len(), 64);
        let original_key = std::fs::read(&k).unwrap();
        assert!(invoke(&a).is_err());
        assert_eq!(std::fs::read(&k).unwrap(), original_key);
        let desc = [
            "descriptor-new",
            "--health",
            &h,
            "--key",
            &k,
            "--output",
            &d,
            "--confirm",
        ];
        let descriptor = invoke(&desc).unwrap();
        let doc_digest = field(&descriptor, "document_sha256");
        assert!(invoke(&desc).is_err());
        let raw = std::fs::read_to_string(&d).unwrap();
        assert_eq!(hex(bootstrap::digest(&raw)), doc_digest);
        invoke(&[
            "invite-public",
            "--health",
            &h,
            "--key",
            &k,
            "--descriptor",
            &d,
            "--output",
            &i,
            "--confirm",
        ])
        .unwrap();
        let preview = invoke(&["preview-import", "--invitation", &i]).unwrap();
        let digest = field(&preview, "document_sha256");
        let wrong = "0".repeat(64);
        assert!(invoke(&[
            "import",
            "--invitation",
            &i,
            "--admission",
            &admission,
            "--profile",
            &p,
            "--trust",
            &t,
            "--sha256",
            digest,
            "--identity-sha256",
            &wrong,
            "--token-ref",
            "env:THEIA_TOKEN",
            "--confirm"
        ])
        .is_err());
        assert!(!Path::new(&p).exists());
        assert!(!Path::new(&t).exists());
        assert!(invoke(&[
            "import",
            "--invitation",
            &i,
            "--admission",
            &admission,
            "--profile",
            &p,
            "--trust",
            &t,
            "--sha256",
            digest,
            "--identity-sha256",
            fingerprint,
            "--token-ref",
            "env:THEIA_TOKEN",
            "--confirm"
        ])
        .unwrap()
        .contains("runtime UNCHANGED"));
        let inspected = invoke(&["inspect", "--profile", &p]).unwrap();
        assert_eq!(field(&inspected, "revision"), "1");
        assert_eq!(field(&inspected, "identity_sha256"), fingerprint);
        let saved = std::fs::read(&p).unwrap();
        assert!(invoke(&["recovery-preview", "--profile", &p, "--descriptor", &d]).is_err());
        assert!(invoke(&[
            "recovery-apply",
            "--profile",
            &p,
            "--descriptor",
            &d,
            "--expected-revision",
            "1",
            "--sha256",
            doc_digest,
            "--identity-sha256",
            fingerprint,
            "--confirm"
        ])
        .is_err());
        assert_eq!(std::fs::read(&p).unwrap(), saved);
        let next = dir.file("next");
        assert!(invoke(&[
            "descriptor-refresh",
            "--health",
            &h,
            "--key",
            &k,
            "--previous",
            &d,
            "--output",
            &next,
            "--sha256",
            &wrong,
            "--confirm"
        ])
        .is_err());
        assert!(!Path::new(&next).exists());
        assert_eq!(std::fs::read_to_string(&d).unwrap(), raw);
    }

    #[test]
    fn publication_cli_checks_fingerprints_and_create_only_exports() {
        let dir = Scratch::new();
        let h = health(&dir);
        let k = dir.file("identity.key");
        let next = dir.file("next.key");
        let p = dir.file("publication.toml");
        let d = dir.file("current");
        let successor = dir.file("successor");
        for key in [&k, &next] {
            invoke(&[
                "identity-new",
                "--inbound",
                "edge",
                "--endpoint",
                "edge.example.org:443",
                "--key",
                key,
                "--confirm",
            ])
            .unwrap();
        }
        let status = invoke(&[
            "publish-new",
            "--health",
            &h,
            "--key",
            &k,
            "--publication",
            &p,
            "--confirm",
        ])
        .unwrap();
        assert_eq!(field(&status, "revision"), "1");
        assert_eq!(field(&status, "next_identity_sha256"), "none");
        let observed = invoke(&["publish-status", "--publication", &p]).unwrap();
        assert_eq!(
            field(&observed, "snapshot_sha256"),
            field(&status, "snapshot_sha256")
        );
        invoke(&[
            "publish-export",
            "--publication",
            &p,
            "--output",
            &d,
            "--confirm",
        ])
        .unwrap();
        let original = std::fs::read(&d).unwrap();
        assert!(invoke(&[
            "publish-export",
            "--publication",
            &p,
            "--output",
            &d,
            "--confirm"
        ])
        .is_err());
        assert_eq!(std::fs::read(&d).unwrap(), original);
        assert!(invoke(&[
            "successor-export",
            "--publication",
            &p,
            "--output",
            &successor,
            "--confirm"
        ])
        .is_err());
        assert!(!Path::new(&successor).exists());
        let wrong = "0".repeat(64);
        let before = std::fs::read(&p).unwrap();
        assert!(invoke(&[
            "publish-refresh",
            "--health",
            &h,
            "--publication",
            &p,
            "--sha256",
            &wrong,
            "--confirm"
        ])
        .is_err());
        assert!(invoke(&["failover-preview", "--health", &h, "--publication", &p]).is_err());
        assert!(invoke(&[
            "failover-apply",
            "--health",
            &h,
            "--publication",
            &p,
            "--sha256",
            &wrong,
            "--health-sha256",
            &wrong,
            "--reference",
            "0",
            "--confirm-recovery-plan"
        ])
        .is_err());
        assert!(invoke(&[
            "rotation-stage",
            "--publication",
            &p,
            "--next-key",
            &next,
            "--sha256",
            &wrong,
            "--identity-sha256",
            &wrong,
            "--confirm"
        ])
        .is_err());
        assert!(invoke(&[
            "rotation-promote",
            "--publication",
            &p,
            "--sha256",
            &wrong,
            "--identity-sha256",
            &wrong,
            "--confirm"
        ])
        .is_err());
        assert_eq!(std::fs::read(&p).unwrap(), before);
    }

    #[test]
    fn config_registration_requires_exact_preview_and_explicit_grants() {
        let dir = Scratch::new();
        let cfg = dir.file("server.toml");
        let h = health(&dir);
        let bundle = dir.file("bundle");
        let p = invoke(&["provision-preview", "--health", &h]).unwrap();
        let health_digest = field(&p, "health_sha256");
        let created = invoke(&[
            "provision-apply",
            "--health",
            &h,
            "--output",
            &bundle,
            "--health-sha256",
            health_digest,
            "--confirm",
        ])
        .unwrap();
        let identity = field(&created, "identity_sha256");
        let source = include_str!("../../../examples/server.toml")
            .replace("REPLACE_WITH_64_LOWERCASE_HEX", &"a".repeat(64))
            .replace(":443", ":8443");
        std::fs::write(&cfg, &source).unwrap();
        let preview = [
            "register-server-preview",
            "--config",
            &cfg,
            "--health",
            &h,
            "--bundle",
            &bundle,
            "--health-sha256",
            health_digest,
            "--identity-sha256",
            identity,
            "--listen",
            "127.0.0.1:443",
            "--grants",
            "device-a",
        ];
        let out = invoke(&preview).unwrap();
        let mut save = preview.to_vec();
        save[0] = "register-server-save";
        assert!(parse(&save).is_err());
        save.extend(["--sha256", field(&out, "approval_sha256"), "--confirm"]);
        assert!(invoke(&save).unwrap().contains("runtime UNCHANGED"));
        let config::Config::Server(doc) = config::read_file(Path::new(&cfg)).unwrap() else {
            panic!()
        };
        assert_eq!(doc.server.inbounds.len(), 2);
        assert!(invoke(&save).is_err());
    }

    #[test]
    fn cli_refuses_relative_paths_unconfirmed_commands_and_malformed_digests() {
        let dir = Scratch::new();
        let p = dir.file("profile");
        let d = dir.file("descriptor");
        let h = "a".repeat(64);
        for args in [
            vec!["inspect", "--profile", "relative.toml"],
            vec![
                "identity-new",
                "--inbound",
                "edge",
                "--endpoint",
                "edge.example.org:443",
                "--key",
                &p,
            ],
            vec![
                "recovery-apply",
                "--profile",
                &p,
                "--descriptor",
                &d,
                "--expected-revision",
                "0",
                "--sha256",
                &h,
                "--identity-sha256",
                &h,
                "--confirm",
            ],
            vec![
                "publish-refresh",
                "--health",
                &p,
                "--publication",
                &d,
                "--sha256",
                "xyz",
                "--confirm",
            ],
            vec![
                "failover-apply",
                "--health",
                &p,
                "--publication",
                &d,
                "--sha256",
                &h,
                "--health-sha256",
                &h,
                "--reference",
                "3",
                "--confirm-recovery-plan",
            ],
        ] {
            assert!(parse(&args).is_err(), "{args:?}");
        }
        assert!(parse(&[
            "invite-issued",
            "--health",
            &p,
            "--key",
            &p,
            "--descriptor",
            &d,
            "--server",
            &p,
            "--user",
            "device-a",
            "--token-file",
            &d,
            "--admission",
            &d,
            "--output",
            &p,
            "--confirm"
        ])
        .is_ok());
        assert!(parse(&[
            "import",
            "--invitation",
            &d,
            "--admission",
            &d,
            "--profile",
            &p,
            "--trust",
            &d,
            "--sha256",
            &h,
            "--identity-sha256",
            &h,
            "--confirm"
        ])
        .is_ok());
    }

    #[test]
    fn offline_mutations_require_existing_material_and_explicit_approval() {
        let dir = Scratch::new();
        let p = dir.file("missing-profile");
        let h = dir.file("missing-health");
        let d = dir.file("missing-descriptor");
        let publication = dir.file("missing-publication");
        let output = dir.file("must-not-exist");
        let digest = "ab".repeat(32);
        let hash = digest.as_str();
        for args in [
            vec!["promotion-preview", "--profile", &p, "--descriptor", &d],
            vec![
                "promotion-apply",
                "--profile",
                &p,
                "--descriptor",
                &d,
                "--expected-revision",
                "1",
                "--snapshot-sha256",
                hash,
                "--sha256",
                hash,
                "--identity-sha256",
                hash,
                "--confirm",
            ],
            vec!["recovery-preview", "--profile", &p, "--descriptor", &d],
            vec![
                "recovery-apply",
                "--profile",
                &p,
                "--descriptor",
                &d,
                "--expected-revision",
                "1",
                "--snapshot-sha256",
                hash,
                "--sha256",
                hash,
                "--identity-sha256",
                hash,
                "--confirm",
            ],
            vec![
                "reenroll-preview",
                "--config",
                &output,
                "--profile",
                &p,
                "--identity-sha256",
                hash,
                "--id",
                "edge",
            ],
            vec![
                "reenroll-save",
                "--config",
                &output,
                "--profile",
                &p,
                "--identity-sha256",
                hash,
                "--id",
                "edge",
                "--sha256",
                hash,
                "--confirm-reenrollment",
            ],
            vec![
                "failover-preview",
                "--health",
                &h,
                "--publication",
                &publication,
            ],
            vec![
                "failover-apply",
                "--health",
                &h,
                "--publication",
                &publication,
                "--sha256",
                hash,
                "--health-sha256",
                hash,
                "--reference",
                "0",
                "--confirm-recovery-plan",
            ],
            vec![
                "provision-apply",
                "--health",
                &h,
                "--output",
                &output,
                "--health-sha256",
                hash,
                "--confirm",
            ],
        ] {
            let command = parse(&args).expect("well-formed command");
            assert!(run(command).is_err(), "missing material accepted: {args:?}");
            assert!(!Path::new(&output).exists());
            assert!(!Path::new(&publication).exists());
        }
        assert!(parse(&[
            "reenroll-save",
            "--config",
            &output,
            "--profile",
            &p,
            "--identity-sha256",
            hash,
            "--id",
            "edge",
            "--sha256",
            hash,
            "--confirm"
        ])
        .is_err());
        assert!(parse(&[
            "recovery-apply",
            "--profile",
            &p,
            "--descriptor",
            &d,
            "--expected-revision",
            "0",
            "--snapshot-sha256",
            hash,
            "--sha256",
            hash,
            "--identity-sha256",
            hash,
            "--confirm"
        ])
        .is_err());
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    #[test]
    fn compiled_profile_accepts_only_its_reality_command_families() {
        let path = if cfg!(windows) {
            r"C:\missing"
        } else {
            "/missing"
        };
        assert_eq!(
            parse(&["provision-preview", "--health", path]).is_ok(),
            cfg!(feature = "server-runtime")
        );
        assert_eq!(
            parse(&["preview-import", "--invitation", path]).is_ok(),
            cfg!(feature = "client-runtime")
        );
        assert!(parse(&["registered-status", "--config", path, "--id", "sample"]).is_ok());
    }

    #[test]
    fn directly_constructed_foreign_registration_is_rejected_before_io() {
        let request = reality_config::Request::Client(reality_config::ClientRequest {
            enrollment: "must-not-be-read".into(),
            identity_sha256: [0; 32],
            id: "sample".into(),
        });
        let result = run_product(
            Command::RegisterConfig {
                config: "must-not-be-read".into(),
                request,
                approval: None,
            },
            Some(crate::Role::Server),
        );
        assert!(matches!(result, Err(Error::Format)));
    }
}
