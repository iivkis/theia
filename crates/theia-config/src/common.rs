//! Shared typed values and lexical validators. No filesystem operations.
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
};

pub const MAX_BYTES: usize = 1024 * 1024;
pub const ANCHOR_PREFIX: &str = "anchor-sha256:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub field: String,
    pub reason: &'static str,
}

impl ConfigError {
    pub fn new(field: impl Into<String>, reason: &'static str) -> Self {
        Self {
            field: field.into(),
            reason,
        }
    }
}
impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.reason)
    }
}
impl std::error::Error for ConfigError {}

pub type Check = Result<(), ConfigError>;
pub fn ensure(ok: bool, field: impl Into<String>, reason: &'static str) -> Check {
    if ok {
        Ok(())
    } else {
        Err(ConfigError::new(field, reason))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecurityMode {
    #[default]
    #[serde(rename = "own-tls")]
    Plain,
    // Laboratory-only typed fixtures. Neither mode is a product setting.
    #[serde(skip)]
    PinnedCertV1,
    #[serde(skip)]
    PinnedCertStreamUpV1,
    SmartReality,
}

impl SecurityMode {
    /// Only these two names are part of the product configuration contract.
    pub fn from_product_name(name: &str) -> Option<Self> {
        match name {
            "own-tls" => Some(Self::Plain),
            "smart-reality" => Some(Self::SmartReality),
            _ => None,
        }
    }

    pub fn canonical_name(self) -> &'static str {
        match self {
            Self::Plain => "own-tls",
            Self::SmartReality => "smart-reality",
            Self::PinnedCertV1 => "pinned-cert-v1 (laboratory)",
            Self::PinnedCertStreamUpV1 => "pinned-cert-stream-up-v1 (laboratory)",
        }
    }

    pub fn is_plain(&self) -> bool {
        *self == Self::Plain
    }

    pub fn is_stream_up(self) -> bool {
        self == Self::PinnedCertStreamUpV1
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalProxy {
    pub http_listen: String,
    pub socks5_listen: String,
}

/// Saved ingress selection, not an instruction to change OS settings.
/// TUN is supported only by standalone Windows Anti-DPI. SmartTheia
/// validation explicitly refuses it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngressMode {
    #[default]
    SystemProxy,
    Tun,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Management {
    pub ipc: String,
    pub log_level: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ui {
    pub language: String,
}

pub use theia_control::valid_id;
pub fn valid_dns(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.parse::<IpAddr>().is_err()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}
pub(crate) fn valid_file_ref(raw: &str) -> bool {
    let Some(path) = raw.strip_prefix("file:") else {
        return false;
    };
    let path = Path::new(path);
    (path.is_absolute() || path.to_string_lossy().starts_with('/'))
        && !path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
        && !raw.contains(['\n', '\r', '\0'])
}
pub fn valid_secret_ref(raw: &str) -> bool {
    if valid_file_ref(raw) {
        return true;
    }
    let Some(var) = raw.strip_prefix("env:") else {
        return false;
    };
    let b = var.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}
pub(crate) fn listen(raw: &str, path: &str) -> Result<SocketAddr, ConfigError> {
    raw.parse::<SocketAddr>()
        .map_err(|_| ConfigError::new(path, "expected IP address and nonzero port"))
        .and_then(|addr| {
            ensure(addr.port() != 0, path, "port must be nonzero")?;
            Ok(addr)
        })
}
pub(crate) fn overlaps(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() != b.port() {
        return false;
    }
    if a.ip() == b.ip() {
        return true;
    }
    match (a.ip(), b.ip()) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x == Ipv4Addr::UNSPECIFIED || y == Ipv4Addr::UNSPECIFIED,
        (IpAddr::V6(x), IpAddr::V6(y)) => x == Ipv6Addr::UNSPECIFIED || y == Ipv6Addr::UNSPECIFIED,
        (IpAddr::V6(x), IpAddr::V4(_)) | (IpAddr::V4(_), IpAddr::V6(x)) => {
            x == Ipv6Addr::UNSPECIFIED
        }
    }
}
pub fn validate_shared(schema: u32, m: &Management, ui: &Ui) -> Check {
    ensure(schema == 1, "schema_version", "only version 1 is supported")?;
    ensure(m.ipc == "auto", "management.ipc", "only auto is supported")?;
    ensure(
        matches!(
            m.log_level.as_str(),
            "error" | "warn" | "info" | "debug" | "trace"
        ),
        "management.log_level",
        "unknown log level",
    )?;
    ensure(
        matches!(ui.language.as_str(), "ru" | "en"),
        "ui.language",
        "unknown language",
    )
}

pub fn valid_remote(raw: &str) -> bool {
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return addr.port() > 0 && !addr.ip().is_unspecified();
    }
    let Some((name, port)) = raw.rsplit_once(':') else {
        return false;
    };
    valid_dns(name) && port.parse::<u16>().is_ok_and(|p| p != 0)
}
/// Both client roles must enforce identical listener constraints.
pub fn validate_proxy(proxy: &LocalProxy, field: &str) -> Check {
    let http_field = format!("{field}.http_listen");
    let socks_field = format!("{field}.socks5_listen");
    let http = listen(&proxy.http_listen, &http_field)?;
    let socks = listen(&proxy.socks5_listen, &socks_field)?;
    for (address, field) in [(http, http_field), (socks, socks_field)] {
        ensure(
            matches!(
                address.ip(),
                IpAddr::V4(Ipv4Addr::LOCALHOST) | IpAddr::V6(Ipv6Addr::LOCALHOST)
            ),
            field,
            "listener must bind to 127.0.0.1 or [::1]",
        )?;
    }
    ensure(
        http != socks,
        field,
        "HTTP and SOCKS5 listener addresses must differ",
    )
}

pub fn valid_prefix(prefix: &str) -> bool {
    prefix.strip_prefix("/v1/").is_some_and(|tail| {
        !tail.is_empty()
            && tail.len() <= 64
            && tail
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

// Reject ambiguous path forms before touching the filesystem. A drive
// letter is not proof that a volume is physically local (mapped drives
// and mounted filesystems are outside this lexical check).
pub fn explicit_file_path(path: &Path) -> bool {
    use std::path::Component;

    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return false;
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        let mut parts = path.components();
        if !matches!(
            parts.next(),
            Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        ) {
            return false;
        }
        // Alternate data streams and device syntax are not invitation files.
        if parts.any(|part| match part {
            Component::Normal(name) => name.to_string_lossy().contains(':'),
            _ => false,
        }) {
            return false;
        }
    }
    true
}

pub fn parse_anchor(value: &str) -> Option<[u8; 32]> {
    let hex = value.strip_prefix(ANCHOR_PREFIX)?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut bytes = [0; 32];
    for (byte, pair) in bytes
        .iter_mut()
        .zip(hex.as_bytes().as_chunks::<2>().0.iter())
    {
        *byte =
            (pair[0] as char).to_digit(16)? as u8 * 16 + (pair[1] as char).to_digit(16)? as u8;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_anchor_rejects_noncanonical_values() {
        let value = format!("{ANCHOR_PREFIX}{}", "ab".repeat(32));
        assert_eq!(parse_anchor(&value), Some([0xab; 32]));
        assert!(parse_anchor(&value.to_uppercase()).is_none());
        assert!(parse_anchor(&format!("{ANCHOR_PREFIX}{}", "ab".repeat(31))).is_none());
        assert!(parse_anchor(&format!("{value} ")).is_none());
    }
}
