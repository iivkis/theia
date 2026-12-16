//! Shared bounded IPC schema and pure codecs. No endpoint or runtime authority.

use crate::{valid_id, Role};
use std::fmt;

pub const MAX_CLIENT_FLOWS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagementError {
    Unsupported,
    NotConfigured,
    UnsafeDirectory,
    UnsafeEndpoint,
    SocketUnavailable,
    Io,
    TimedOut,
    InvalidReply,
    CandidateRejected,
}

impl fmt::Display for ManagementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Unsupported => "local management IPC unsupported on this platform",
            Self::NotConfigured => "THEIA_CONTROL_DIR is not configured",
            Self::UnsafeDirectory => "management runtime directory is unsafe",
            Self::UnsafeEndpoint => "management pipe name or Windows security identity is unsafe",
            Self::SocketUnavailable => "local management socket unavailable",
            Self::Io => "local management I/O failed",
            Self::TimedOut => "local management request timed out",
            Self::InvalidReply => "invalid local management response",
            Self::CandidateRejected => "candidate or expected revision rejected; query status if Apply outcome is uncertain",
        };
        f.write_str(message)
    }
}

impl std::error::Error for ManagementError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusCommand {
    ClientStatus,
    ClientLifecycle,
    ClientDisconnect {
        expected_revision: u64,
        config_sha256: [u8; 32],
        instance: [u8; 32],
    },
    ClientPreview {
        expected_revision: u64,
        candidate_sha256: [u8; 32],
    },
    ClientApply {
        expected_revision: u64,
        candidate_sha256: [u8; 32],
    },
    Health,
    Status,
    /// Explicitly rejected in this read-only slice. Never reload implicitly.
    Reload,
    /// Read-only preflight; does not modify config or runtime.
    CheckReload,
    /// Read-only restart readiness: validates TLS and tests fresh TCP/UDP ports.
    /// Never reserves a port, stops listeners or commits new runtime state.
    CheckRestart,
    /// Advisory last-same-port-identity recovery readiness (no PEM values).
    CheckTlsRollback,
    CheckAuthRollback,
    ApplyAuthRollback {
        expected_revision: u64,
    },
    CheckRestartRollback,
    ApplyRestartRollback {
        expected_revision: u64,
    },
    CheckRestartBound {
        expected_revision: u64,
        candidate_sha256: [u8; 32],
    },
    /// Read-only, exact saved-file bound observation for one inbound/user.
    AccessStatus {
        inbound: [u8; 64],
        user: [u8; 64],
        saved_sha256: [u8; 32],
    },
    RealityStatus {
        id: [u8; 64],
        len: u8,
        manifest: [u8; 32],
    },
    /// Explicit one-shot CAS on the protected native management endpoint.
    ApplyTlsRollback {
        expected_revision: u64,
    },
    /// Read-only validation of a quota-only saved candidate.
    CheckQuota,
    /// Native occupancy-aware quota resize, mandatory revision/SHA CAS.
    ApplyQuotaBound {
        expected_revision: u64,
        candidate_sha256: [u8; 32],
    },
    /// Explicit restart cutover, requires saved TOML SHA-256 and revision CAS.
    /// Only distinct new ports with unchanged quotas/roster are supported.
    ApplyRestartBound {
        expected_revision: u64,
        candidate_sha256: [u8; 32],
        /// Fingerprint of actual CERT + PRIVATE KEY PEM content, not TOML.
        tls_sha256: [u8; 32],
    },
    /// Explicit opt-in CAS auth publication, supported only by Linux server.
    ApplyReload {
        expected_revision: u64,
    },
    /// Confirm exact saved TOML bytes, not an unrelated file on this server.
    ApplyReloadBound {
        expected_revision: u64,
        candidate_sha256: [u8; 32],
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyLifecycle {
    pub revision: u64,
    pub config_sha256: [u8; 32],
    pub instance: [u8; 32],
    /// 0 inactive, 1 preparing, 2 connected, 3 stopping, 4 recovery required.
    pub phase: u8,
    /// Both listeners are bound and admission is open.
    pub listeners_ready: bool,
    /// 0 not applied, 1 verified applied, 2 unknown / conflict.
    pub proxy_applied: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusReply {
    ClientLifecycle(ProxyLifecycle),
    /// Acknowledges admission closure, NOT completed CAS restoration.
    ClientDisconnectAccepted {
        revision: u64,
        instance: [u8; 32],
    },
    ClientRunning {
        revision: u64,
        config_sha256: [u8; 32],
        descriptor_revision: u64,
        transport: u8,
        xhttp: u8,
        fallback: bool,
        routing_revision: u64,
        routing_state: u8,
        routing_totals: Box<[u64; 38]>,
        flow_counts: Option<[u16; 4]>,
        /// 0 inactive, 1 preparing, 2 isolated lab capture, 3 recovery required.
        capture_state: u8,
    },
    ClientReady {
        revision: u64,
    },
    ClientApplied {
        revision: u64,
    },
    Healthy,
    Running {
        inbounds: usize,
    },
    RunningRevision {
        inbounds: usize,
        revision: u64,
    },
    AccessObserved {
        revision: u64,
        /// 0 missing inbound, 1 no grant/user, 2 disabled, 3 authorized for new sessions.
        state: u8,
    },
    Unsupported,
    /// Candidate passes the deliberately narrow compatibility preflight.
    Compatible,
    /// Existing authorization CAS path is sufficient; no restart is needed.
    RestartAuthorizationOnly,
    /// Some active listener bind must be reused: maintenance is required.
    RestartRequiresMaintenance,
    /// Exact existing TCP/UDP ports can rotate fully prevalidated TLS identities.
    RestartSamePortTlsReady,
    /// Valid quota-only candidate, no active connection is revoked.
    QuotaReady,
    QuotaApplied {
        revision: u64,
    },
    /// All NEW candidate ports were temporarily bound, then released.
    RestartFreshPortsBindable,
    RestartApplied {
        revision: u64,
    },
    TlsRollbackReady {
        revision: u64,
        remaining_seconds: u64,
    },
    TlsRollbackApplied {
        revision: u64,
    },
    AuthRollbackReady {
        revision: u64,
        remaining_seconds: u64,
    },
    AuthRollbackApplied {
        revision: u64,
    },
    RestartRollbackReady {
        revision: u64,
        remaining_seconds: u64,
    },
    RestartRollbackApplied {
        revision: u64,
    },
    RestartPreview {
        same_port: bool,
        material_sha256: [u8; 32],
    },
    RealityRunning {
        generation: u64,
        revision: u64,
        health_revision: u64,
        active_reference: u8,
        overlap: bool,
    },
    RealitySuspended,
    Applied {
        revision: u64,
    },
}

impl StatusCommand {
    /// The wire schema stays shared, but a product may only issue commands
    /// owned by its compiled runtime. Exhaustive matching makes a new verb
    /// choose an owner rather than silently inheriting network permission.
    pub const fn role(self) -> Role {
        match self {
            Self::ClientStatus
            | Self::ClientLifecycle
            | Self::ClientDisconnect { .. }
            | Self::ClientPreview { .. }
            | Self::ClientApply { .. } => Role::Client,
            Self::Health
            | Self::Status
            | Self::Reload
            | Self::CheckReload
            | Self::CheckRestart
            | Self::CheckTlsRollback
            | Self::CheckAuthRollback
            | Self::ApplyAuthRollback { .. }
            | Self::CheckRestartRollback
            | Self::ApplyRestartRollback { .. }
            | Self::CheckRestartBound { .. }
            | Self::AccessStatus { .. }
            | Self::RealityStatus { .. }
            | Self::ApplyTlsRollback { .. }
            | Self::CheckQuota
            | Self::ApplyQuotaBound { .. }
            | Self::ApplyRestartBound { .. }
            | Self::ApplyReload { .. }
            | Self::ApplyReloadBound { .. } => Role::Server,
        }
    }

    pub fn reality_status(id: &str, manifest: [u8; 32]) -> Result<Self, ManagementError> {
        if !valid_id(id) || manifest == [0; 32] {
            return Err(ManagementError::InvalidReply);
        }
        let mut bytes = [0; 64];
        bytes[..id.len()].copy_from_slice(id.as_bytes());
        Ok(Self::RealityStatus {
            id: bytes,
            len: id.len() as u8,
            manifest,
        })
    }
}

fn positive_decimal(value: &str) -> Option<u64> {
    if value.is_empty()
        || value.starts_with('0')
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    value.parse().ok()
}

pub fn parse_apply_revision(command: &[u8]) -> Option<u64> {
    let raw = command.strip_prefix(b"apply-reload rev=")?;
    positive_decimal(std::str::from_utf8(raw).ok()?)
}

/// Canonical lowercase hex only; no ambiguity or relaxed delimiters.
fn decode_digest(raw: &str) -> Option<[u8; 32]> {
    if raw.len() != 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut digest = [0u8; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(digest)
}

pub fn parse_bound_revision(command: &[u8]) -> Option<(u64, [u8; 32])> {
    parse_bound_command(command, b"apply-reload rev=")
}

pub fn parse_restart_revision(command: &[u8]) -> Option<(u64, [u8; 32], [u8; 32])> {
    let raw = std::str::from_utf8(command.strip_prefix(b"restart-apply rev=")?).ok()?;
    let (revision, hashes) = raw.split_once(" sha256=")?;
    let (document, tls) = hashes.split_once(" tls-sha256=")?;
    Some((
        positive_decimal(revision)?,
        decode_digest(document)?,
        decode_digest(tls)?,
    ))
}

pub fn parse_restart_preview(command: &[u8]) -> Option<(u64, [u8; 32])> {
    parse_bound_command(command, b"restart-preview rev=")
}
pub fn parse_restart_rollback(command: &[u8]) -> Option<u64> {
    positive_decimal(
        std::str::from_utf8(command.strip_prefix(b"restart-rollback-apply rev=")?).ok()?,
    )
}
pub fn parse_access_status(command: &[u8]) -> Option<(&str, &str, [u8; 32])> {
    let raw = std::str::from_utf8(command.strip_prefix(b"access-status inbound=")?).ok()?;
    let (inbound, tail) = raw.split_once(" user=")?;
    let (user, digest) = tail.split_once(" sha256=")?;
    if !valid_id(inbound) || !valid_id(user) {
        return None;
    }
    Some((inbound, user, decode_digest(digest)?))
}

fn access_id(bytes: &[u8; 64]) -> Option<&str> {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if bytes[len..].iter().any(|&b| b != 0) {
        return None;
    }
    let id = std::str::from_utf8(&bytes[..len]).ok()?;
    valid_id(id).then_some(id)
}

pub fn parse_reality_status(command: &[u8]) -> Option<(&str, [u8; 32])> {
    let raw = std::str::from_utf8(command.strip_prefix(b"reality-status id=")?).ok()?;
    let (id, digest) = raw.split_once(" manifest=")?;
    if !valid_id(id) {
        return None;
    }
    Some((id, decode_digest(digest)?))
}

pub fn parse_auth_rollback_revision(command: &[u8]) -> Option<u64> {
    positive_decimal(std::str::from_utf8(command.strip_prefix(b"auth-rollback-apply rev=")?).ok()?)
}

pub fn parse_tls_rollback_revision(command: &[u8]) -> Option<u64> {
    let raw = std::str::from_utf8(command.strip_prefix(b"tls-rollback-apply rev=")?).ok()?;
    positive_decimal(raw)
}

pub fn parse_quota_revision(command: &[u8]) -> Option<(u64, [u8; 32])> {
    parse_bound_command(command, b"quota-apply rev=")
}

pub fn parse_bound_command(command: &[u8], prefix: &[u8]) -> Option<(u64, [u8; 32])> {
    let rest = std::str::from_utf8(command.strip_prefix(prefix)?).ok()?;
    let (revision, digest) = rest.split_once(" sha256=")?;
    Some((positive_decimal(revision)?, decode_digest(digest)?))
}

pub fn encode_client_hex(value: [u8; 32]) -> String {
    value.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn parse_disconnect(command: &[u8]) -> Option<(u64, [u8; 32], [u8; 32])> {
    let line = std::str::from_utf8(command.strip_prefix(b"client-disconnect rev=")?).ok()?;
    let (revision, tail) = line.split_once(" sha256=")?;
    let (digest, instance) = tail.split_once(" instance=")?;
    Some((
        positive_decimal(revision)?,
        decode_digest(digest)?,
        decode_digest(instance)?,
    ))
}

pub fn encode_client_request(command: StatusCommand) -> Result<Vec<u8>, ManagementError> {
    Ok(match command {
        StatusCommand::ClientStatus => b"client-status\n".to_vec(),
        StatusCommand::ClientLifecycle => b"client-lifecycle\n".to_vec(),
        StatusCommand::ClientDisconnect {
            expected_revision,
            config_sha256,
            instance,
        } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            format!(
                "client-disconnect rev={expected_revision} sha256={} instance={}\n",
                encode_client_hex(config_sha256),
                encode_client_hex(instance)
            )
            .into_bytes()
        }
        StatusCommand::ClientPreview {
            expected_revision,
            candidate_sha256,
        }
        | StatusCommand::ClientApply {
            expected_revision,
            candidate_sha256,
        } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            let action = if matches!(command, StatusCommand::ClientApply { .. }) {
                "apply"
            } else {
                "preview"
            };
            let hex = candidate_sha256
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            format!("client-{action} rev={expected_revision} sha256={hex}\n").into_bytes()
        }
        _ => return Err(ManagementError::Unsupported),
    })
}

pub fn encode_server_request(command: StatusCommand) -> Result<Vec<u8>, ManagementError> {
    Ok(match command {
        StatusCommand::Health => b"health\n".to_vec(),
        StatusCommand::Status => b"status\n".to_vec(),
        StatusCommand::Reload => b"reload\n".to_vec(),
        StatusCommand::CheckReload => b"check-reload\n".to_vec(),
        StatusCommand::CheckRestart => b"check-restart\n".to_vec(),
        StatusCommand::CheckRestartBound {
            expected_revision,
            candidate_sha256,
        } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            let digest = candidate_sha256
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            format!("restart-preview rev={expected_revision} sha256={digest}\n").into_bytes()
        }
        StatusCommand::CheckRestartRollback => b"restart-rollback-check\n".to_vec(),
        StatusCommand::ApplyRestartRollback { expected_revision } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            format!("restart-rollback-apply rev={expected_revision}\n").into_bytes()
        }
        StatusCommand::AccessStatus {
            inbound,
            user,
            saved_sha256,
        } => {
            let inbound = access_id(&inbound).ok_or(ManagementError::InvalidReply)?;
            let user = access_id(&user).ok_or(ManagementError::InvalidReply)?;
            let digest: String = saved_sha256.iter().map(|b| format!("{b:02x}")).collect();
            format!("access-status inbound={inbound} user={user} sha256={digest}\n").into_bytes()
        }
        StatusCommand::RealityStatus { id, len, manifest } => {
            let raw = id
                .get(..usize::from(len))
                .ok_or(ManagementError::InvalidReply)?;
            let name = std::str::from_utf8(raw).map_err(|_| ManagementError::InvalidReply)?;
            if !valid_id(name) {
                return Err(ManagementError::InvalidReply);
            }
            let digest = manifest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            format!("reality-status id={name} manifest={digest}\n").into_bytes()
        }
        StatusCommand::CheckAuthRollback => b"auth-rollback-check\n".to_vec(),
        StatusCommand::ApplyAuthRollback { expected_revision } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            format!("auth-rollback-apply rev={expected_revision}\n").into_bytes()
        }
        StatusCommand::CheckTlsRollback => b"tls-rollback-check\n".to_vec(),
        StatusCommand::ApplyTlsRollback { expected_revision } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            format!("tls-rollback-apply rev={expected_revision}\n").into_bytes()
        }
        StatusCommand::CheckQuota => b"check-quota\n".to_vec(),
        StatusCommand::ApplyQuotaBound {
            expected_revision,
            candidate_sha256,
        } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            let digest = candidate_sha256
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            format!("quota-apply rev={expected_revision} sha256={digest}\n").into_bytes()
        }
        StatusCommand::ApplyRestartBound {
            expected_revision,
            candidate_sha256,
            tls_sha256,
        } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            let digest = candidate_sha256
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let tls = tls_sha256
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            format!("restart-apply rev={expected_revision} sha256={digest} tls-sha256={tls}\n")
                .into_bytes()
        }
        StatusCommand::ApplyReload { expected_revision } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            format!("apply-reload rev={expected_revision}\n").into_bytes()
        }
        StatusCommand::ApplyReloadBound {
            expected_revision,
            candidate_sha256,
        } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            let digest = candidate_sha256
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            format!("apply-reload rev={expected_revision} sha256={digest}\n").into_bytes()
        }
        _ => return Err(ManagementError::Unsupported),
    })
}

pub fn decode_client_reply(
    command: StatusCommand,
    reply: &[u8],
) -> Result<StatusReply, ManagementError> {
    let raw = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
    if raw == "ERR unsupported\n" {
        return Err(ManagementError::Unsupported);
    }
    if raw == "theia-client-v1 rejected\n" {
        return Err(ManagementError::CandidateRejected);
    }
    let line = raw
        .strip_prefix("theia-client-v1 ")
        .and_then(|s| s.strip_suffix('\n'))
        .ok_or(ManagementError::InvalidReply)?;
    let parsed = (|| match command {
        StatusCommand::ClientLifecycle => {
            let mut fields = line.strip_prefix("lifecycle r=")?.split(' ');
            let revision = positive_decimal(fields.next()?)?;
            let config_sha256 = decode_digest(fields.next()?.strip_prefix("sha256=")?)?;
            let instance = decode_digest(fields.next()?.strip_prefix("instance=")?)?;
            let phase = match fields.next()?.strip_prefix("phase=")? {
                "0" => 0,
                "1" => 1,
                "2" => 2,
                "3" => 3,
                "4" => 4,
                _ => return None,
            };
            let listeners_ready = match fields.next()?.strip_prefix("listeners=")? {
                "0" => false,
                "1" => true,
                _ => return None,
            };
            let proxy_applied = match fields.next()?.strip_prefix("applied=")? {
                "0" => 0,
                "1" => 1,
                "2" => 2,
                _ => return None,
            };
            if fields.next().is_some()
                || (phase == 2 && (!listeners_ready || proxy_applied != 1))
                || (phase != 2 && listeners_ready)
            {
                return None;
            }
            Some(StatusReply::ClientLifecycle(ProxyLifecycle {
                revision,
                config_sha256,
                instance,
                phase,
                listeners_ready,
                proxy_applied,
            }))
        }
        StatusCommand::ClientDisconnect {
            expected_revision,
            instance,
            ..
        } => {
            let (revision, nonce) = line
                .strip_prefix("disconnect-accepted r=")?
                .split_once(" instance=")?;
            let revision = positive_decimal(revision)?;
            let nonce = decode_digest(nonce)?;
            (revision == expected_revision && nonce == instance)
                .then_some(StatusReply::ClientDisconnectAccepted { revision, instance })
        }
        StatusCommand::ClientStatus => {
            let mut fields = line.split(' ');
            let revision = positive_decimal(fields.next()?.strip_prefix("r=")?)?;
            let config_sha256 = decode_digest(fields.next()?.strip_prefix("sha256=")?)?;
            let d = fields.next()?.strip_prefix("d=")?;
            let descriptor_revision = if d == "0" { 0 } else { positive_decimal(d)? };
            let transport = match fields.next()?.strip_prefix("t=")? {
                "0" => 0,
                "2" => 2,
                "3" => 3,
                _ => return None,
            };
            let xhttp = match fields.next()?.strip_prefix("x=")? {
                "0" => 0,
                "1" => 1,
                "2" => 2,
                _ => return None,
            };
            let fallback = match fields.next()?.strip_prefix("f=")? {
                "0" => false,
                "1" => true,
                _ => return None,
            };
            let unsigned = |raw: &str| {
                if raw == "0" {
                    Some(0)
                } else {
                    positive_decimal(raw)
                }
            };
            let routing_revision = unsigned(fields.next()?.strip_prefix("rr=")?)?;
            let routing_state = match fields.next()?.strip_prefix("rs=")? {
                "0" => 0,
                "1" => 1,
                "2" => 2,
                "3" => 3,
                _ => return None,
            };
            if (routing_state == 1 || routing_state == 2) != (routing_revision != 0) {
                return None;
            }
            let mut counters = fields.next()?.strip_prefix("rt=")?.split(',');
            let mut routing_totals = [0; 38];
            for counter in &mut routing_totals {
                *counter = unsigned(counters.next()?)?;
            }
            let raw_flows = fields.next()?.strip_prefix("fs=")?;
            let flow_counts = if raw_flows == "unknown" {
                None
            } else {
                let mut parts = raw_flows.split(',');
                let mut counts = [0u16; 4];
                for count in &mut counts {
                    *count = u16::try_from(unsigned(parts.next()?)?).ok()?;
                }
                if parts.next().is_some()
                    || counts.iter().map(|n| usize::from(*n)).sum::<usize>() > MAX_CLIENT_FLOWS
                {
                    return None;
                }
                Some(counts)
            };
            let capture_state = match fields.next()?.strip_prefix("cap=")? {
                "0" => 0,
                "1" => 1,
                "2" => 2,
                "3" => 3,
                _ => return None,
            };
            if counters.next().is_some()
                || fields.next().is_some()
                || ((transport == 0) != (xhttp == 0))
            {
                return None;
            }
            Some(StatusReply::ClientRunning {
                revision,
                config_sha256,
                descriptor_revision,
                transport,
                xhttp,
                fallback,
                routing_revision,
                routing_state,
                routing_totals: Box::new(routing_totals),
                flow_counts,
                capture_state,
            })
        }
        StatusCommand::ClientPreview {
            expected_revision, ..
        } => {
            let revision = positive_decimal(line.strip_prefix("ready r=")?)?;
            (revision == expected_revision).then_some(StatusReply::ClientReady { revision })
        }
        StatusCommand::ClientApply {
            expected_revision, ..
        } => {
            let revision = positive_decimal(line.strip_prefix("applied r=")?)?;
            (Some(revision) == expected_revision.checked_add(1))
                .then_some(StatusReply::ClientApplied { revision })
        }
        _ => None,
    })();
    parsed.ok_or(ManagementError::InvalidReply)
}

pub fn decode_server_reply(
    command: StatusCommand,
    reply: &[u8],
) -> Result<StatusReply, ManagementError> {
    if reply == b"theia-health-v1 ok\n" && command == StatusCommand::Health {
        return Ok(StatusReply::Healthy);
    }
    if reply == b"ERR unsupported\n" && command == StatusCommand::Reload {
        return Ok(StatusReply::Unsupported);
    }
    if matches!(command, StatusCommand::CheckRestartBound { .. }) {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        if let Some((mode, digest)) = text
            .strip_prefix("theia-restart-preview-v1 ")
            .and_then(|s| s.strip_suffix('\n'))
            .and_then(|s| s.split_once(" sha256="))
        {
            let same_port = match mode {
                "same-port" => true,
                "fresh" => false,
                _ => return Err(ManagementError::InvalidReply),
            };
            return Ok(StatusReply::RestartPreview {
                same_port,
                material_sha256: decode_digest(digest).ok_or(ManagementError::InvalidReply)?,
            });
        }
        return match text {
            "theia-restart-preview-v1 rejected\n" => Err(ManagementError::CandidateRejected),
            "ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if command == StatusCommand::CheckRestartRollback {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        if let Some((revision, seconds)) = text
            .strip_prefix("theia-restart-rollback-v1 ready revision=")
            .and_then(|s| s.strip_suffix('\n'))
            .and_then(|s| s.split_once(" seconds="))
        {
            if let (Some(revision), Some(remaining_seconds)) =
                (positive_decimal(revision), positive_decimal(seconds))
            {
                if remaining_seconds <= 300 {
                    return Ok(StatusReply::RestartRollbackReady {
                        revision,
                        remaining_seconds,
                    });
                }
            }
        }
        return match text {
            "theia-restart-rollback-v1 unavailable\n" => Err(ManagementError::CandidateRejected),
            "ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if let StatusCommand::ApplyRestartRollback { expected_revision } = command {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        let applied = text
            .strip_prefix("theia-restart-rollback-v1 applied revision=")
            .and_then(|s| s.strip_suffix('\n'))
            .and_then(positive_decimal);
        return match applied {
            Some(revision) if Some(revision) == expected_revision.checked_add(1) => {
                Ok(StatusReply::RestartRollbackApplied { revision })
            }
            _ if text == "theia-restart-rollback-v1 rejected\n" => {
                Err(ManagementError::CandidateRejected)
            }
            _ if text == "ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if matches!(command, StatusCommand::RealityStatus { .. }) {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        if text == "theia-reality-v1 suspended\n" {
            return Ok(StatusReply::RealitySuspended);
        }
        if text == "ERR unsupported\n" {
            return Err(ManagementError::Unsupported);
        }
        let parsed = (|| {
            let mut fields = text
                .strip_prefix("theia-reality-v1 ")?
                .strip_suffix('\n')?
                .split(' ');
            let generation = positive_decimal(fields.next()?.strip_prefix("g=")?)?;
            let revision = positive_decimal(fields.next()?.strip_prefix("r=")?)?;
            let health_revision = positive_decimal(fields.next()?.strip_prefix("h=")?)?;
            let active_reference = match fields.next()?.strip_prefix("a=")? {
                "0" => 0,
                "1" => 1,
                "2" => 2,
                _ => return None,
            };
            let overlap = match fields.next()?.strip_prefix("o=")? {
                "0" => false,
                "1" => true,
                _ => return None,
            };
            if fields.next().is_some() {
                return None;
            }
            Some(StatusReply::RealityRunning {
                generation,
                revision,
                health_revision,
                active_reference,
                overlap,
            })
        })();
        return parsed.ok_or(ManagementError::InvalidReply);
    }
    if command == StatusCommand::CheckAuthRollback {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        if let Some((revision, seconds)) = text
            .strip_prefix("theia-auth-rollback-v1 ready revision=")
            .and_then(|s| s.strip_suffix('\n'))
            .and_then(|s| s.split_once(" seconds="))
        {
            if let (Some(revision), Some(remaining_seconds)) =
                (positive_decimal(revision), positive_decimal(seconds))
            {
                if remaining_seconds <= 300 {
                    return Ok(StatusReply::AuthRollbackReady {
                        revision,
                        remaining_seconds,
                    });
                }
            }
        }
        return match text {
            "theia-auth-rollback-v1 unavailable\n" => Err(ManagementError::CandidateRejected),
            "ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if let StatusCommand::ApplyAuthRollback { expected_revision } = command {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        let applied = text
            .strip_prefix("theia-auth-rollback-v1 applied revision=")
            .and_then(|s| s.strip_suffix('\n'))
            .and_then(positive_decimal);
        return match applied {
            Some(revision) if Some(revision) == expected_revision.checked_add(1) => {
                Ok(StatusReply::AuthRollbackApplied { revision })
            }
            _ if text == "theia-auth-rollback-v1 rejected\n" => {
                Err(ManagementError::CandidateRejected)
            }
            _ if text == "ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if command == StatusCommand::CheckTlsRollback {
        let reply = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        let info = reply
            .strip_prefix("theia-tls-rollback-v1 ready revision=")
            .and_then(|value| value.strip_suffix('\n'))
            .and_then(|value| value.split_once(" seconds="));
        if let Some((revision, seconds)) = info {
            let revision = positive_decimal(revision);
            let remaining_seconds = positive_decimal(seconds);
            if let (Some(revision), Some(remaining_seconds)) = (revision, remaining_seconds) {
                if remaining_seconds <= 300 {
                    return Ok(StatusReply::TlsRollbackReady {
                        revision,
                        remaining_seconds,
                    });
                }
            }
        }
        return match reply {
            "theia-tls-rollback-v1 unavailable\n" => Err(ManagementError::CandidateRejected),
            "ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if let StatusCommand::ApplyTlsRollback { expected_revision } = command {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        let applied = text
            .strip_prefix("theia-tls-rollback-v1 applied revision=")
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(positive_decimal);
        return match applied {
            Some(revision) if Some(revision) == expected_revision.checked_add(1) => {
                Ok(StatusReply::TlsRollbackApplied { revision })
            }
            _ if reply == b"theia-tls-rollback-v1 rejected\n" => {
                Err(ManagementError::CandidateRejected)
            }
            _ if reply == b"ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if command == StatusCommand::CheckQuota {
        return match reply {
            b"theia-quota-v1 ready\n" => Ok(StatusReply::QuotaReady),
            b"theia-quota-v1 rejected\n" => Err(ManagementError::CandidateRejected),
            b"ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if let StatusCommand::ApplyQuotaBound {
        expected_revision, ..
    } = command
    {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        let applied = text
            .strip_prefix("theia-quota-v1 applied revision=")
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(positive_decimal);
        return match applied {
            Some(revision) if Some(revision) == expected_revision.checked_add(1) => {
                Ok(StatusReply::QuotaApplied { revision })
            }
            _ if reply == b"theia-quota-v1 rejected\n" => Err(ManagementError::CandidateRejected),
            _ if reply == b"ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if let StatusCommand::ApplyRestartBound {
        expected_revision, ..
    } = command
    {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        let applied = text
            .strip_prefix("theia-restart-v1 applied revision=")
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(positive_decimal);
        return match applied {
            Some(revision) if Some(revision) == expected_revision.checked_add(1) => {
                Ok(StatusReply::RestartApplied { revision })
            }
            _ if reply == b"theia-restart-v1 rejected\n" => Err(ManagementError::CandidateRejected),
            _ if reply == b"ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if command == StatusCommand::CheckRestart {
        return match reply {
            b"theia-restart-v1 auth-only\n" => Ok(StatusReply::RestartAuthorizationOnly),
            b"theia-restart-v1 maintenance\n" => Ok(StatusReply::RestartRequiresMaintenance),
            b"theia-restart-v1 same-port-tls\n" => Ok(StatusReply::RestartSamePortTlsReady),
            b"theia-restart-v1 ports-bindable\n" => Ok(StatusReply::RestartFreshPortsBindable),
            b"theia-restart-v1 rejected\n" => Err(ManagementError::CandidateRejected),
            b"ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if command == StatusCommand::CheckReload {
        return match reply {
            b"theia-check-v1 compatible\n" => Ok(StatusReply::Compatible),
            b"theia-check-v1 rejected\n" => Err(ManagementError::CandidateRejected),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if let StatusCommand::ApplyReload { expected_revision }
    | StatusCommand::ApplyReloadBound {
        expected_revision, ..
    } = command
    {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        if let Some(revision) = text
            .strip_prefix("theia-apply-v1 applied revision=")
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(positive_decimal)
        {
            if Some(revision) == expected_revision.checked_add(1) {
                return Ok(StatusReply::Applied { revision });
            }
        }
        return if reply == b"theia-apply-v1 rejected\n" {
            Err(ManagementError::CandidateRejected)
        } else if reply == b"ERR unsupported\n" {
            Err(ManagementError::Unsupported)
        } else {
            Err(ManagementError::InvalidReply)
        };
    }
    if matches!(command, StatusCommand::AccessStatus { .. }) {
        if reply == b"ERR unsupported\n" {
            return Err(ManagementError::Unsupported);
        }
        let raw = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        let (revision, state) = raw
            .strip_prefix("theia-access-v1 revision=")
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(|line| line.split_once(" state="))
            .ok_or(ManagementError::InvalidReply)?;
        let revision = positive_decimal(revision).ok_or(ManagementError::InvalidReply)?;
        let state = match state {
            "0" => 0,
            "1" => 1,
            "2" => 2,
            "3" => 3,
            _ => return Err(ManagementError::InvalidReply),
        };
        return Ok(StatusReply::AccessObserved { revision, state });
    }
    if command == StatusCommand::Status {
        let reply = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        if let Some((count, revision)) = reply
            .strip_prefix("theia-status-v2 running inbounds=")
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(|line| line.split_once(" revision="))
        {
            let inbounds = positive_decimal(count).filter(|_| count.len() <= 7);
            let revision = positive_decimal(revision);
            if let (Some(inbounds), Some(revision)) = (inbounds, revision) {
                if let Ok(inbounds) = usize::try_from(inbounds) {
                    return Ok(StatusReply::RunningRevision { inbounds, revision });
                }
            }
        }
        if let Some(number) = reply
            .strip_prefix("theia-status-v1 running inbounds=")
            .and_then(|line| line.strip_suffix('\n'))
        {
            if !number.starts_with('0')
                && number.bytes().all(|byte| byte.is_ascii_digit())
                && number.len() <= 7
            {
                if let Ok(inbounds) = number.parse::<usize>() {
                    return Ok(StatusReply::Running { inbounds });
                }
            }
        }
    }
    Err(ManagementError::InvalidReply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_do_not_share_command_namespaces() {
        assert_eq!(StatusCommand::ClientStatus.role(), Role::Client);
        assert_eq!(StatusCommand::Health.role(), Role::Server);
        assert_eq!(
            encode_client_request(StatusCommand::Health),
            Err(ManagementError::Unsupported)
        );
        assert_eq!(
            encode_server_request(StatusCommand::ClientStatus),
            Err(ManagementError::Unsupported)
        );
    }

    #[test]
    fn revision_and_digest_are_canonical() {
        assert_eq!(parse_apply_revision(b"apply-reload rev=7"), Some(7));
        for value in [
            b"0".as_slice(),
            b"07",
            b"+7",
            b"7\n",
            b"18446744073709551616",
        ] {
            let command = [b"apply-reload rev=".as_slice(), value].concat();
            assert_eq!(parse_apply_revision(&command), None);
        }
        let hash = "ab".repeat(32);
        let wire = format!("apply-reload rev=7 sha256={hash}");
        assert_eq!(parse_bound_revision(wire.as_bytes()), Some((7, [0xab; 32])));
        assert_eq!(parse_bound_revision(wire.to_uppercase().as_bytes()), None);
        assert_eq!(decode_digest(&hash.to_uppercase()), None);
    }

    #[test]
    fn replies_are_bound_to_the_requested_operation() {
        assert_eq!(
            decode_server_reply(StatusCommand::Health, b"theia-health-v1 ok\n"),
            Ok(StatusReply::Healthy)
        );
        assert_eq!(
            decode_server_reply(StatusCommand::Status, b"theia-health-v1 ok\n"),
            Err(ManagementError::InvalidReply)
        );
        let command = StatusCommand::ClientApply {
            expected_revision: 7,
            candidate_sha256: [1; 32],
        };
        assert_eq!(
            decode_client_reply(command, b"theia-client-v1 applied r=8\n"),
            Ok(StatusReply::ClientApplied { revision: 8 })
        );
        assert_eq!(
            decode_client_reply(command, b"theia-client-v1 applied r=7\n"),
            Err(ManagementError::InvalidReply)
        );
    }

    #[test]
    fn identity_and_manifest_are_validated_before_encoding() {
        assert!(StatusCommand::reality_status("inbound-1", [1; 32]).is_ok());
        assert_eq!(
            StatusCommand::reality_status("../foreign", [1; 32]),
            Err(ManagementError::InvalidReply)
        );
        assert_eq!(
            StatusCommand::reality_status("inbound", [0; 32]),
            Err(ManagementError::InvalidReply)
        );
    }
}
