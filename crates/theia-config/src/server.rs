//! Server TOML schema and admission-independent structural validation.
use crate::common::{
    ensure, explicit_file_path, listen, overlaps, valid_dns, valid_file_ref, valid_id, valid_prefix,
    valid_remote, validate_shared, Check, ConfigError, Management, SecurityMode, Ui,
};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, path::Path};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerDocument {
    pub schema_version: u32,
    pub server: ServerSettings,
    pub management: Management,
    pub ui: Ui,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSettings {
    pub enabled: bool,
    pub inbounds: Vec<Inbound>,
    pub users: Vec<User>,
    pub policy: ServerPolicy,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inbound {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub security_mode: SecurityMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality: Option<RealityBinding>,
    pub allowed_user_ids: Vec<String>,
    pub quic_listen: String,
    pub h2_listen: String,
    pub server_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tls_cert: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tls_key: String,
}

/// Private local paths and initial owner-confirmed enrollment root.
/// No bearer, key bytes or reference private material is stored here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealityBinding {
    pub health_store: String,
    pub bundle: String,
    pub initial_health_sha256: [u8; 32],
    pub identity_sha256: [u8; 32],
    pub manifest_sha256: [u8; 32],
}
impl RealityBinding {
    fn valid(&self) -> bool {
        self.initial_health_sha256 != [0; 32]
            && self.identity_sha256 != [0; 32]
            && self.manifest_sha256 != [0; 32]
            && self.health_store != self.bundle
            && [&self.health_store, &self.bundle].into_iter().all(|p| {
                explicit_file_path(Path::new(p))
                    && !p.chars().any(char::is_control)
            })
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub id: String,
    pub token_sha256: String,
    pub disabled: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerPolicy {
    pub allow_private_ips: bool,
    pub max_connections_per_user: u32,
    pub max_connections_total: u32,
    pub connect_timeout_ms: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing: Option<crate::routing::Settings>,
}
impl ServerDocument {
    pub fn validate(&self) -> Check {
        validate_shared(self.schema_version, &self.management, &self.ui)?;
        ensure(
            !self.server.users.is_empty(),
            "server.users",
            "at least one user is required",
        )?;
        ensure(
            !self.server.inbounds.is_empty(),
            "server.inbounds",
            "at least one inbound is required",
        )?;
        let mut user_ids = HashSet::new();
        let mut token_digests = HashSet::new();
        for (i, user) in self.server.users.iter().enumerate() {
            let field = format!("server.users[{i}]");
            ensure(valid_id(&user.id), format!("{field}.id"), "invalid user ID")?;
            ensure(
                user_ids.insert(user.id.as_str()),
                format!("{field}.id"),
                "duplicate user ID",
            )?;
            ensure(
                user.token_sha256.len() == 64
                    && user
                        .token_sha256
                        .bytes()
                        .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x)),
                format!("{field}.token_sha256"),
                "expected 64 lowercase hex digits",
            )?;
            ensure(
                token_digests.insert(user.token_sha256.as_str()),
                format!("{field}.token_sha256"),
                "duplicate token digest",
            )?;
        }
        let mut inbound_ids = HashSet::new();
        let mut udp_listeners = Vec::new();
        let mut tcp_listeners = Vec::new();
        for (i, inbound) in self.server.inbounds.iter().enumerate() {
            let field = format!("server.inbounds[{i}]");
            ensure(
                valid_id(&inbound.id),
                format!("{field}.id"),
                "invalid inbound ID",
            )?;
            ensure(
                inbound_ids.insert(inbound.id.as_str()),
                format!("{field}.id"),
                "duplicate inbound ID",
            )?;
            ensure(
                !inbound.allowed_user_ids.is_empty(),
                format!("{field}.allowed_user_ids"),
                "explicit grant list must not be empty",
            )?;
            let mut grants = HashSet::new();
            for user_id in &inbound.allowed_user_ids {
                ensure(
                    user_ids.contains(user_id.as_str()),
                    format!("{field}.allowed_user_ids"),
                    "unknown user grant",
                )?;
                ensure(
                    grants.insert(user_id),
                    format!("{field}.allowed_user_ids"),
                    "duplicate user grant",
                )?;
            }
            let udp = listen(&inbound.quic_listen, &format!("{field}.quic_listen"))?;
            let tcp = listen(&inbound.h2_listen, &format!("{field}.h2_listen"))?;
            let reality =
                inbound.security_mode == SecurityMode::SmartReality;
            ensure(
                reality || inbound.security_mode.is_plain(),
                format!("{field}.security_mode"),
                "only own TLS and smart-reality are supported",
            )?;
            ensure(
                if reality {
                    inbound.path_prefix.is_none()
                } else {
                    inbound
                        .path_prefix
                        .as_deref()
                        .is_some_and(valid_prefix)
                },
                format!("{field}.path_prefix"),
                "own TLS requires an explicit /v1/<prefix>; REALITY uses the signed descriptor",
            )?;
            if reality {
                ensure(
                    inbound.reality.as_ref().is_some_and(RealityBinding::valid),
                    format!("{field}.reality"),
                    "approved REALITY bundle and trust root required",
                )?;
                ensure(
                    inbound.tls_cert.is_empty() && inbound.tls_key.is_empty(),
                    format!("{field}.tls_cert"),
                    "own-TLS material prohibited in REALITY",
                )?;
                ensure(
                    tcp == udp,
                    format!("{field}.quic_listen"),
                    "REALITY requires one TCP/UDP listen address and port",
                )?;
                ensure(
                    valid_remote(&format!("{}:{}", inbound.server_name, tcp.port())),
                    format!("{field}.server_name"),
                    "REALITY endpoint host is invalid",
                )?;
            } else {
                ensure(
                    inbound.reality.is_none(),
                    format!("{field}.reality"),
                    "REALITY material prohibited in own TLS",
                )?;
                ensure(
                    valid_dns(&inbound.server_name),
                    format!("{field}.server_name"),
                    "invalid DNS name",
                )?;
                ensure(
                    valid_file_ref(&inbound.tls_cert),
                    format!("{field}.tls_cert"),
                    "expected absolute file: reference",
                )?;
                ensure(
                    valid_file_ref(&inbound.tls_key),
                    format!("{field}.tls_key"),
                    "expected absolute file: reference",
                )?;
            }
            ensure(
                !udp_listeners.iter().any(|x| overlaps(*x, udp)),
                format!("{field}.quic_listen"),
                "UDP listener overlaps another inbound",
            )?;
            ensure(
                !tcp_listeners.iter().any(|x| overlaps(*x, tcp)),
                format!("{field}.h2_listen"),
                "TCP listener overlaps another inbound",
            )?;
            udp_listeners.push(udp);
            tcp_listeners.push(tcp);
        }
        let p = &self.server.policy;
        if let Some(routing) = &p.routing {
            routing.validate().map_err(|_| {
                ConfigError::new("server.policy.routing", "invalid routing settings")
            })?;
        }
        ensure(
            p.max_connections_per_user > 0,
            "server.policy.max_connections_per_user",
            "must be positive",
        )?;
        ensure(
            p.max_connections_total > 0,
            "server.policy.max_connections_total",
            "must be positive",
        )?;
        ensure(
            p.max_connections_per_user <= p.max_connections_total,
            "server.policy.max_connections_per_user",
            "must not exceed total connection cap",
        )?;
        ensure(
            p.connect_timeout_ms > 0,
            "server.policy.connect_timeout_ms",
            "must be positive",
        )
    }
}
