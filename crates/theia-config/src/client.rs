//! Client TOML schema and structural validation. No runtime or secret I/O.
use crate::common::{
    ensure, explicit_file_path, parse_anchor, valid_dns, valid_file_ref, valid_id, valid_prefix,
    valid_remote, valid_secret_ref, validate_proxy, validate_shared, Check, IngressMode, LocalProxy,
    Management, SecurityMode, Ui,
};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, path::Path};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientDocument {
    pub schema_version: u32,
    pub client: ClientSettings,
    pub management: Management,
    pub ui: Ui,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSettings {
    pub active_profile: String,
    #[serde(default)]
    pub ingress_mode: IngressMode,
    pub profiles: Vec<Profile>,
    pub proxy: LocalProxy,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    pub server: String,
    pub server_name: String,
    pub auth_token: String,
    pub security_mode: SecurityMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality_profile: Option<RealityClientBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_mode: Option<XhttpMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca: Option<String>,
    pub transport: Transport,
    pub quic_connect_timeout_ms: u32,
    pub quic_negative_cache_ttl_s: u32,
    /// Local consent for this profile, never supplied by an invitation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_dpi: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_dpi_stun: Option<bool>,
}
/// The imported root is immutable even as the separate signed trust
/// history advances. Pin the exact enrollment bytes and independent root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealityClientBinding {
    pub enrollment: String,
    pub enrollment_sha256: [u8; 32],
    pub identity_sha256: [u8; 32],
}
impl RealityClientBinding {
    fn valid(&self) -> bool {
        self.enrollment_sha256 != [0; 32]
            && self.identity_sha256 != [0; 32]
            && explicit_file_path(Path::new(&self.enrollment))
            && !self.enrollment.chars().any(char::is_control)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Auto,
    H3,
    H2,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XhttpMode {
    Auto,
    StreamOne,
    StreamUp,
}

impl Profile {
    /// Both supported security modes use the same XHTTP selection.
    pub fn effective_xhttp_mode(&self) -> XhttpMode {
        self.xhttp_mode.unwrap_or(XhttpMode::Auto)
    }
}
impl ClientDocument {
    pub fn validate(&self) -> Check {
        validate_shared(self.schema_version, &self.management, &self.ui)?;
        ensure(
            self.client.ingress_mode == IngressMode::SystemProxy,
            "client.ingress_mode",
            "TUN is not supported for server-connected client mode",
        )?;
        ensure(
            !self.client.profiles.is_empty(),
            "client.profiles",
            "at least one profile is required",
        )?;
        let mut ids = HashSet::new();
        for (i, profile) in self.client.profiles.iter().enumerate() {
            let field = format!("client.profiles[{i}]");
            ensure(
                valid_id(&profile.id),
                format!("{field}.id"),
                "invalid profile ID",
            )?;
            ensure(
                ids.insert(profile.id.as_str()),
                format!("{field}.id"),
                "duplicate profile ID",
            )?;
            ensure(
                valid_remote(&profile.server),
                format!("{field}.server"),
                "invalid host:port or [IPv6]:port",
            )?;
            ensure(
                valid_secret_ref(&profile.auth_token),
                format!("{field}.auth_token"),
                "expected env:NAME or absolute file: reference",
            )?;
            ensure(
                profile.tls_ca.as_ref().is_none_or(|path| {
                    valid_file_ref(path) || parse_anchor(path).is_some()
                }),
                format!("{field}.tls_ca"),
                "expected absolute PEM CA reference or canonical pinned anchor",
            )?;
            ensure(
                if profile.security_mode == SecurityMode::SmartReality {
                    profile.path_prefix.is_none()
                } else {
                    profile
                        .path_prefix
                        .as_deref()
                        .is_some_and(valid_prefix)
                },
                format!("{field}.path_prefix"),
                "own TLS requires an explicit /v1/<prefix>; REALITY uses the signed descriptor",
            )?;
            if profile.security_mode == SecurityMode::SmartReality {
                ensure(
                    profile
                        .reality_profile
                        .as_ref()
                        .is_some_and(RealityClientBinding::valid),
                    format!("{field}.reality_profile"),
                    "pinned private REALITY enrollment required",
                )?;
                ensure(
                    profile
                        .server
                        .rsplit_once(':')
                        .is_some_and(|(host, _)| host == profile.server_name),
                    format!("{field}.server_name"),
                    "REALITY server_name is the endpoint host, not reference SNI",
                )?;
                ensure(
                    profile.tls_ca.is_none(),
                    format!("{field}.tls_ca"),
                    "own-TLS CA prohibited in REALITY",
                )?;
            } else {
                ensure(
                    profile.reality_profile.is_none(),
                    format!("{field}.reality_profile"),
                    "REALITY enrollment prohibited in own TLS",
                )?;
                ensure(
                    valid_dns(&profile.server_name),
                    format!("{field}.server_name"),
                    "invalid TLS server name",
                )?;
                ensure(
                    profile.security_mode.is_plain(),
                    format!("{field}.security_mode"),
                    "only own-tls and smart-reality are supported",
                )?;
            }
            ensure(
                (500..=15_000).contains(&profile.quic_connect_timeout_ms),
                format!("{field}.quic_connect_timeout_ms"),
                "must be within 500..=15000",
            )?;
            ensure(
                profile.direct_dpi_stun != Some(true) || profile.direct_dpi == Some(true),
                format!("{field}.direct_dpi_stun"),
                "requires explicit direct_dpi consent",
            )?;
            ensure(
                profile.quic_negative_cache_ttl_s <= 86_400,
                format!("{field}.quic_negative_cache_ttl_s"),
                "must be within 0..=86400",
            )?;
        }
        ensure(
            ids.contains(self.client.active_profile.as_str()),
            "client.active_profile",
            "unknown profile",
        )?;
        validate_proxy(&self.client.proxy, "client.proxy")
    }
}

