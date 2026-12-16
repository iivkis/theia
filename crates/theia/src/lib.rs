//! Theia Client and Theia Server runtimes, sharing Theia Core and SmartTheia.
//! Theia command-line contract. Parsing never triggers networking, file I/O,
//! or OS proxy modifications; the executable dispatches runtime commands.

#[cfg(any(feature = "client-runtime", test))]
pub mod anti_dpi;
mod bounded_input;
pub mod camouflage_batch;
pub mod camouflage_discovery;
pub mod camouflage_domain_dns;
pub mod camouflage_dual;
pub mod camouflage_dual_batch;
pub mod camouflage_egress;
pub mod camouflage_h3_probe;
pub mod camouflage_interfaces;
pub mod camouflage_probe;
pub mod camouflage_workflow;
mod channel_binding;
#[cfg(any(feature = "client-runtime", test))]
pub mod client;
#[cfg(not(any(feature = "client-runtime", test)))]
pub mod client {
    pub use crate::net::error::ClientError;
}
pub mod client_import;
pub mod config;
#[cfg(any(feature = "client-runtime", test))]
mod connection_pool;
pub mod descriptor;
#[cfg(feature = "client-runtime")]
pub mod descriptor_cli;
pub mod diagnostics;
pub mod executable;
#[cfg(any(feature = "client-runtime", feature = "server-runtime", test))]
mod h2_btls;
#[cfg(any(feature = "client-runtime", test))]
pub mod h3_client;
#[cfg(feature = "server-runtime")]
pub mod h3_server;
pub mod identity_data;
#[cfg(any(feature = "server-runtime", test))]
pub mod identity_publication;
pub mod identity_tls;
pub mod invite;
#[cfg(feature = "server-runtime")]
pub mod live_auth;
#[cfg(any(feature = "client-runtime", test))]
pub mod local_proxy;
pub mod management;
mod net;
mod network_scope;
mod own_tls;
mod padding;
pub use theia_transport::pki;
pub mod product;
pub use theia_wire::protocol;
#[cfg(feature = "client-runtime")]
mod qr_import;
pub mod quic_core;
pub mod quic_transport;
#[cfg(test)]
#[path = "../tests/support/tls.rs"]
mod test_tls;
#[cfg(test)]
extern crate self as theia;
#[cfg(feature = "server-runtime")]
pub(crate) mod quota;
pub mod reality_admission;
pub mod reality_bootstrap;
#[cfg(any(feature = "server-runtime", test))]
mod reality_checkpoint;
pub mod reality_cli;
pub mod reality_config;
#[cfg(feature = "server-runtime")]
pub mod reality_generation;
#[cfg(feature = "server-runtime")]
mod reality_live;
#[cfg(any(feature = "server-runtime", test))]
pub mod reality_provision;
#[cfg(feature = "server-runtime")]
pub mod reality_quic;
mod reality_quic_wire;
#[cfg(all(
    feature = "server-runtime",
    any(target_os = "linux", target_os = "windows")
))]
mod reality_root_history;
#[cfg(feature = "server-runtime")]
pub mod reality_tcp;
#[cfg(feature = "server-runtime")]
pub mod reference_cli;
pub mod reference_health;
#[cfg(feature = "server-runtime")]
pub mod reference_maintenance;
use theia_relay::{relay_batch, relay_liveness};
#[cfg(feature = "server-runtime")]
pub mod reload_preflight;
#[cfg(feature = "server-runtime")]
pub mod restart_guard;
pub mod routing;
#[cfg(all(
    feature = "server-runtime",
    any(target_os = "linux", target_os = "windows")
))]
pub(crate) mod runtime_generation;
pub mod security_profile;
#[cfg(feature = "server-runtime")]
pub mod server;
#[cfg(test)]
#[path = "../tests/support/shared_port.rs"]
mod shared_port;
mod split_http;
mod tcp_bbr;
mod traffic;
pub use theia_transport::transport_policy;
pub mod tui;
pub(crate) mod tui_candidate_batch;
pub(crate) mod tui_candidates;
pub(crate) mod tui_discovery;
pub(crate) mod tui_domain;
pub mod tui_editor;
mod tui_menu;
pub(crate) mod tui_probe;
#[cfg(any(feature = "client-runtime", test))]
mod tui_profile_diagnostics;
#[cfg(any(feature = "client-runtime", test))]
mod tui_reality_enroll;
#[cfg(any(feature = "server-runtime", test))]
mod tui_reality_provision;
mod tui_reality_register;
mod tui_reality_review;
mod tui_reality_status;
#[cfg(any(feature = "server-runtime", test))]
pub(crate) mod tui_runtime;
#[cfg(any(feature = "server-runtime", test))]
mod tui_server_process;
mod tui_share;
mod tui_staged_material;
#[cfg(all(windows, feature = "client-runtime"))]
pub(crate) mod tui_system_proxy;
use theia_tui::widgets as tui_widgets;
mod udp_metadata;
mod udp_relay;
#[cfg(target_os = "windows")]
pub mod windows_control;
#[cfg(all(windows, any(feature = "client-runtime", test)))]
pub(crate) mod windows_mode;
#[cfg(windows)]
mod windows_paths;
#[cfg(all(windows, any(feature = "client-runtime", test)))]
pub mod windows_system_proxy;
#[cfg(any(feature = "client-runtime", feature = "server-runtime", test))]
mod xhttp;

use std::fmt;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Server,
    Client,
}

impl Role {
    /// Whether this role's operations are compiled into the current profile.
    pub(crate) const fn compiled(self) -> bool {
        match self {
            Self::Server => cfg!(feature = "server-runtime"),
            Self::Client => cfg!(feature = "client-runtime"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help(Option<&'static str>),
    Version,
    AntiDpiValidate {
        config: String,
    },
    AntiDpiTui {
        config: Option<String>,
    },
    AntiDpiStatus {
        config: String,
    },
    AntiDpiChange {
        config: String,
        instance: [u8; 32],
        revision: u64,
        policy: [u8; 32],
        candidate: Option<[u8; 32]>,
    },
    AntiDpiApply {
        config: String,
        confirm: Option<[u8; 32]>,
        enroll: bool,
    },
    AntiDpiTunService,
    AntiDpiTunDisconnect {
        confirm: Option<[u8; 32]>,
    },
    AntiDpiTunRecover {
        confirm: Option<[u8; 32]>,
    },
    AntiDpiConnect {
        config: String,
        confirm: Option<[u8; 32]>,
    },
    AntiDpiPreflight {
        config: String,
    },
    AntiDpiCatalog {
        overlay: Option<String>,
    },
    AntiDpiDiagnostic {
        config: String,
        overlay: Option<String>,
        domains: Vec<String>,
        confirm: Option<[u8; 32]>,
        anonymous: bool,
        owned: bool,
    },
    #[cfg(feature = "client-runtime")]
    Trust(descriptor_cli::Command),
    #[cfg(feature = "server-runtime")]
    Reference(reference_cli::Command),
    Reality(reality_cli::Command),
    Tui {
        role: Option<Role>,
    },
    TuiEdit {
        role: Role,
        config: String,
    },
    ServerRun {
        config: String,
    },
    ServerStatus,
    ServerCheckReload,
    ServerCheckRestart,
    ServerTlsFingerprint {
        config: String,
    },
    ServerTlsRollbackCheck,
    ServerTlsRollbackApply {
        expected_revision: u64,
    },
    ServerCheckQuota,
    ServerApplyQuota {
        expected_revision: u64,
        candidate_sha256: [u8; 32],
    },
    ServerApplyRestart {
        expected_revision: u64,
        candidate_sha256: [u8; 32],
        tls_sha256: [u8; 32],
    },
    ServerApplyReload {
        expected_revision: u64,
    },
    ServerApplyReloadBound {
        expected_revision: u64,
        candidate_sha256: [u8; 32],
    },
    ServerAuthRollbackCheck,
    ServerAuthRollbackApply {
        expected_revision: u64,
    },
    ServerRestartRollbackCheck,
    ServerRestartRollbackApply {
        expected_revision: u64,
    },
    ClientRun {
        config: String,
    },
    /// Explicit opt-in. Native Windows only; server role cannot use this.
    ClientRunSystemProxy {
        config: String,
    },
    ClientStatus,
    ClientLifecycle,
    ClientDisconnect {
        expected_revision: u64,
        config_sha256: [u8; 32],
        instance: [u8; 32],
    },
    ClientLinuxRedirectLab {
        config: String,
        journal: String,
        port: u16,
    },
    ClientLinuxRecoverLab {
        journal: String,
    },
    ClientLinuxHostLab {
        config: String,
        port: u16,
    },
    ClientLinuxHostRearm,
    ClientLinuxHostRecover,
    /// Explicit backend compatibility check, never activates capture.
    /// Internal bounded handle-lifetime fixture, no network operations.
    WinDivertGuardHolder,
    ClientWinDivertScopeDropLab {
        directory: String,
        dll_sha256: [u8; 32],
        sys_sha256: [u8; 32],
        interface: u32,
        seconds: u32,
    },
    ClientWinDivertRedirectLab {
        config: String,
        directory: String,
        dll_sha256: [u8; 32],
        sys_sha256: [u8; 32],
        targets: Vec<std::net::SocketAddr>,
        seconds: u32,
    },
    ClientWinDivertInterfaceRedirectLab {
        config: String,
        directory: String,
        dll_sha256: [u8; 32],
        sys_sha256: [u8; 32],
        capture: u32,
        carrier: u32,
        seconds: u32,
    },
    ClientWinDivertTcpRelayLab {
        config: String,
        directory: String,
        dll_sha256: [u8; 32],
        sys_sha256: [u8; 32],
        target: std::net::SocketAddr,
    },
    ClientWinDivertUdpRelayLab {
        config: String,
        directory: String,
        dll_sha256: [u8; 32],
        sys_sha256: [u8; 32],
        target: std::net::SocketAddr,
        flows: usize,
    },
    ClientWinDivertLoopback {
        directory: String,
        dll_sha256: [u8; 32],
        sys_sha256: [u8; 32],
    },
    ClientWinDivertCheck {
        directory: String,
        dll_sha256: [u8; 32],
        sys_sha256: [u8; 32],
        install_lab: bool,
    },
    ClientApply {
        expected_revision: u64,
        candidate_sha256: [u8; 32],
        apply: bool,
    },
    ClientProxyStatus,
    ClientProxyRecover,
    ConfigValidate {
        config: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    InvalidArguments,
    InvalidRole,
    InvalidConfigPath,
    NonUtf8Argument,
    NotImplemented(&'static str),
    Config(config::ConfigError),
    Trust(descriptor::Error),
    Reference(reference_health::Error),
    Reality(reality_bootstrap::Error),
    Server(net::error::ServerError),
    Management(management::ManagementError),
    Client(net::error::ClientError),
    #[cfg(all(windows, any(feature = "client-runtime", test)))]
    SystemProxy(windows_system_proxy::ProxyError),
    Tui(&'static str),
    TunRecovery,
    #[cfg(all(feature = "client-runtime", windows, target_arch = "x86_64"))]
    TunConnect(u32),
}

impl CliError {
    #[cfg(all(feature = "client-runtime", windows, target_arch = "x86_64"))]
    pub(crate) fn tun_connect(error: std::io::Error) -> Self {
        routing::windows_guard::service::ConnectIssue::from_error(&error)
            .map_or(Self::TunRecovery, |issue| Self::TunConnect(issue.code()))
    }

    /// The distinction allows scripts to separate bad syntax from unavailable features.
    pub fn exit_code(self) -> i32 {
        match self {
            Self::NotImplemented(_) => 3,
            _ => 2,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArguments => {
                write!(f, "invalid arguments; run 'theia --help' for usage")
            }
            Self::InvalidRole => write!(f, "invalid role; expected 'server' or 'client'"),
            Self::InvalidConfigPath => write!(f, "missing or invalid --config path"),
            Self::NonUtf8Argument => write!(f, "arguments must be UTF-8"),
            Self::Config(error) => write!(f, "configuration invalid: {error}"),
            Self::Trust(error) => write!(f, "offline trust: {error}"),
            Self::Reference(error) => write!(f, "reference health: {error}"),
            Self::Reality(error) => write!(f, "reality provisioning: {error}"),
            Self::Server(error) => write!(f, "server failed: {error}"),
            Self::Management(error) => write!(f, "management status unavailable: {error}"),
            Self::Client(error) => write!(f, "client failed: {error}"),
            #[cfg(all(windows, any(feature = "client-runtime", test)))]
            Self::SystemProxy(error) => write!(f, "Windows system proxy: {error}"),
            Self::Tui(message) => write!(f, "TUI failed: {message}"),
            Self::TunRecovery => write!(f, "TUN recovery refused or uncertain; inspect recovery status; no unconditional reset performed"),
            #[cfg(all(feature = "client-runtime", windows, target_arch = "x86_64"))]
            Self::TunConnect(code) => {
                match routing::windows_guard::service::ConnectIssue::from_code(*code) {
                    Some(issue) => write!(f, "{issue}"),
                    None => write!(f, "TUN connection refused; inspect recovery status"),
                }
            }
            Self::NotImplemented(feature) => write!(
                f,
                "{feature} is not implemented; no network or system proxy was started"
            ),
        }
    }
}

impl std::error::Error for CliError {}

fn config_path(raw: &str) -> Result<String, CliError> {
    if raw.is_empty() || raw.starts_with('-') {
        Err(CliError::InvalidConfigPath)
    } else {
        Ok(raw.to_owned())
    }
}

fn role(raw: &str) -> Result<Role, CliError> {
    match raw {
        "server" => Ok(Role::Server),
        "client" => Ok(Role::Client),
        _ => Err(CliError::InvalidRole),
    }
}

/// Accept only exact 64-char lowercase hex for the saved TOML SHA256.
fn parse_restart_digest(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let mut digest = [0u8; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(digest)
}

fn expected_revision(raw: &str) -> Result<u64, CliError> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CliError::InvalidArguments);
    }
    raw.parse::<u64>().map_err(|_| CliError::InvalidArguments)
}

#[cfg(any(feature = "client-runtime", test))]
fn parse_anti_dpi_diagnostic(
    path: &str,
    mut args: &[&str],
    owned: bool,
) -> Result<Command, CliError> {
    let overlay = if let ["--overlay", path, rest @ ..] = args {
        args = rest;
        Some(config_path(path)?)
    } else {
        None
    };
    let ["--domains", selected, rest @ ..] = args else {
        return Err(CliError::InvalidArguments);
    };
    if selected.len() > anti_dpi::catalog::MAX_JOB_DOMAINS * 254 {
        return Err(CliError::InvalidArguments);
    }
    let domains = selected.split(',').map(str::to_owned).collect::<Vec<_>>();
    if domains.is_empty()
        || domains.len() > anti_dpi::catalog::MAX_JOB_DOMAINS
        || domains.iter().any(|name| name.is_empty())
    {
        return Err(CliError::InvalidArguments);
    }
    let (confirm, anonymous) = match rest {
        [] => (None, false),
        ["--confirm", digest] => (
            Some(parse_restart_digest(digest).ok_or(CliError::InvalidArguments)?),
            false,
        ),
        ["--confirm", digest, "--anonymous"] => (
            Some(parse_restart_digest(digest).ok_or(CliError::InvalidArguments)?),
            true,
        ),
        _ => return Err(CliError::InvalidArguments),
    };
    if owned && overlay.is_some() {
        return Err(CliError::InvalidArguments);
    }
    Ok(Command::AntiDpiDiagnostic {
        config: config_path(path)?,
        overlay,
        domains,
        confirm,
        anonymous,
        owned,
    })
}

/// Parse arguments excluding argv[0]; reject unknown and duplicate flags.
/// A recognized runtime command is NOT evidence that a runtime exists.
pub fn parse(args: &[String]) -> Result<Command, CliError> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    #[cfg(not(feature = "native-ingress-lab"))]
    if matches!(args.as_slice(), ["client", "linux" | "windivert", ..]) {
        return Err(CliError::NotImplemented(
            "native ingress laboratory (excluded from MVP build)",
        ));
    }
    match args.as_slice() {
        [] | ["tui"] => Ok(Command::Tui { role: None }),
        ["--help" | "-h"] => Ok(Command::Help(None)),
        ["--version" | "-V"] => Ok(Command::Version),
        ["tui", "--help" | "-h"] => Ok(Command::Help(Some("tui"))),
        ["server", "--help" | "-h"] => Ok(Command::Help(Some("server"))),
        ["client", "--help" | "-h"] => Ok(Command::Help(Some("client"))),
        ["config", "--help" | "-h"] => Ok(Command::Help(Some("config"))),
        ["anti-dpi", "--help" | "-h"] => Ok(Command::Help(Some("anti-dpi"))),
        ["anti-dpi", "tun-owner-service"] => Ok(Command::AntiDpiTunService),
        ["anti-dpi", "tun-disconnect"] => Ok(Command::AntiDpiTunDisconnect { confirm: None }),
        ["anti-dpi", "tun-disconnect", "--confirm", digest] => Ok(Command::AntiDpiTunDisconnect {
            confirm: Some(parse_restart_digest(digest).ok_or(CliError::InvalidArguments)?),
        }),
        ["anti-dpi", "tun-recover"] => Ok(Command::AntiDpiTunRecover { confirm: None }),
        ["anti-dpi", "tun-recover", "--confirm", digest] => Ok(Command::AntiDpiTunRecover {
            confirm: Some(parse_restart_digest(digest).ok_or(CliError::InvalidArguments)?),
        }),
        ["anti-dpi", "status", "--config", path] => Ok(Command::AntiDpiStatus {
            config: config_path(path)?,
        }),
        ["anti-dpi", mode @ ("live-apply" | "disconnect"), "--config", path, "--instance", instance, "--revision", revision, "--policy", policy, rest @ ..] =>
        {
            if revision.is_empty()
                || revision.starts_with('0')
                || !revision.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(CliError::InvalidArguments);
            }
            let candidate = match (*mode, rest) {
                ("live-apply", ["--confirm", digest]) => {
                    Some(parse_restart_digest(digest).ok_or(CliError::InvalidArguments)?)
                }
                ("disconnect", []) => None,
                _ => return Err(CliError::InvalidArguments),
            };
            Ok(Command::AntiDpiChange {
                config: config_path(path)?,
                instance: parse_restart_digest(instance).ok_or(CliError::InvalidArguments)?,
                revision: revision.parse().map_err(|_| CliError::InvalidArguments)?,
                policy: parse_restart_digest(policy).ok_or(CliError::InvalidArguments)?,
                candidate,
            })
        }
        ["anti-dpi", "tui"] => Ok(Command::AntiDpiTui { config: None }),
        ["anti-dpi", "tui", "--config", path] => Ok(Command::AntiDpiTui {
            config: Some(config_path(path)?),
        }),
        ["anti-dpi", mode @ ("apply" | "enroll" | "connect"), "--config", path, rest @ ..] => {
            let config = config_path(path)?;
            let confirm = match rest {
                [] => None,
                ["--confirm", digest] => {
                    Some(parse_restart_digest(digest).ok_or(CliError::InvalidArguments)?)
                }
                _ => return Err(CliError::InvalidArguments),
            };
            if *mode == "connect" {
                Ok(Command::AntiDpiConnect { config, confirm })
            } else {
                Ok(Command::AntiDpiApply {
                    config,
                    confirm,
                    enroll: *mode == "enroll",
                })
            }
        }
        #[cfg(any(feature = "client-runtime", test))]
        ["anti-dpi", mode @ ("diagnose" | "diagnose-owned"), "--config", path, rest @ ..] => {
            parse_anti_dpi_diagnostic(path, rest, *mode == "diagnose-owned")
        }
        ["anti-dpi", "catalog"] => Ok(Command::AntiDpiCatalog { overlay: None }),
        ["anti-dpi", "catalog", "--overlay", path] => Ok(Command::AntiDpiCatalog {
            overlay: Some(config_path(path)?),
        }),
        ["anti-dpi", "validate", "--config", path] => Ok(Command::AntiDpiValidate {
            config: config_path(path)?,
        }),
        ["anti-dpi", "preflight", "--config", path] => Ok(Command::AntiDpiPreflight {
            config: config_path(path)?,
        }),
        #[cfg(feature = "client-runtime")]
        ["trust", "--help" | "-h"] => Ok(Command::Help(Some("trust"))),
        #[cfg(feature = "client-runtime")]
        ["trust", rest @ ..] => descriptor_cli::parse(rest).map(Command::Trust),
        #[cfg(feature = "server-runtime")]
        ["reference", "--help" | "-h"] => Ok(Command::Help(Some("reference"))),
        #[cfg(feature = "server-runtime")]
        ["reference", rest @ ..] => reference_cli::parse(rest).map(Command::Reference),
        ["reality", "--help" | "-h"] => Ok(Command::Help(Some("reality"))),
        ["reality", rest @ ..] => reality_cli::parse(rest).map(Command::Reality),
        ["tui", "--role", selected] => Ok(Command::Tui {
            role: Some(role(selected)?),
        }),
        ["tui", "--role", selected, "--config", path]
        | ["tui", "--config", path, "--role", selected] => Ok(Command::TuiEdit {
            role: role(selected)?,
            config: config_path(path)?,
        }),
        ["server", "status"] => Ok(Command::ServerStatus),
        ["server", "reload", "--check"] => Ok(Command::ServerCheckReload),
        ["server", "restart", "--check"] => Ok(Command::ServerCheckRestart),
        ["server", "tls", "rollback", "--check"] => Ok(Command::ServerTlsRollbackCheck),
        ["server", "tls", "rollback", "--apply", "--expected-revision", revision, "--confirm"] => {
            Ok(Command::ServerTlsRollbackApply {
                expected_revision: expected_revision(revision)?,
            })
        }
        ["server", "tls", "fingerprint", "--config", path] => Ok(Command::ServerTlsFingerprint {
            config: config_path(path)?,
        }),
        ["server", "quota", "--check"] => Ok(Command::ServerCheckQuota),
        ["server", "restart", "--apply", "--expected-revision", revision, "--sha256", digest, "--tls-sha256", tls_digest, "--confirm"] => {
            Ok(Command::ServerApplyRestart {
                expected_revision: expected_revision(revision)?,
                candidate_sha256: parse_restart_digest(digest).ok_or(CliError::InvalidArguments)?,
                tls_sha256: parse_restart_digest(tls_digest).ok_or(CliError::InvalidArguments)?,
            })
        }
        ["server", "quota", "--apply", "--expected-revision", revision, "--sha256", digest, "--confirm"] =>
        {
            let expected_revision = revision
                .parse::<u64>()
                .ok()
                .filter(|value| *value > 0)
                .filter(|_| !revision.starts_with('0'))
                .filter(|_| revision.bytes().all(|byte| byte.is_ascii_digit()))
                .ok_or(CliError::InvalidArguments)?;
            let candidate_sha256 =
                parse_restart_digest(digest).ok_or(CliError::InvalidArguments)?;
            Ok(Command::ServerApplyQuota {
                expected_revision,
                candidate_sha256,
            })
        }
        ["server", "reload", "--apply", "--expected-revision", revision, "--sha256", digest, "--confirm"] => {
            Ok(Command::ServerApplyReloadBound {
                expected_revision: expected_revision(revision)?,
                candidate_sha256: parse_restart_digest(digest).ok_or(CliError::InvalidArguments)?,
            })
        }
        ["server", "restart", "rollback", "--check"] => Ok(Command::ServerRestartRollbackCheck),
        ["server", "restart", "rollback", "--apply", "--expected-revision", revision, "--confirm"] => {
            Ok(Command::ServerRestartRollbackApply {
                expected_revision: expected_revision(revision)?,
            })
        }
        ["server", "auth", "rollback", "--check"] => Ok(Command::ServerAuthRollbackCheck),
        ["server", "auth", "rollback", "--apply", "--expected-revision", revision, "--confirm"] => {
            Ok(Command::ServerAuthRollbackApply {
                expected_revision: expected_revision(revision)?,
            })
        }
        ["server", "reload", "--expected-revision", raw] => {
            if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err(CliError::InvalidArguments);
            }
            let expected_revision = raw.parse::<u64>().map_err(|_| CliError::InvalidArguments)?;
            Ok(Command::ServerApplyReload { expected_revision })
        }
        ["server", "run", "--config", path] => Ok(Command::ServerRun {
            config: config_path(path)?,
        }),
        ["client", "run", "--config", path] => Ok(Command::ClientRun {
            config: config_path(path)?,
        }),
        ["client", "run", "--config", path, "--system-proxy", "--confirm"] => {
            Ok(Command::ClientRunSystemProxy {
                config: config_path(path)?,
            })
        }
        ["client", "status"] => Ok(Command::ClientStatus),
        ["client", "lifecycle"] => Ok(Command::ClientLifecycle),
        ["client", "disconnect", "--expected-revision", revision, "--sha256", digest, "--instance", instance, "--confirm"] => {
            Ok(Command::ClientDisconnect {
                expected_revision: expected_revision(revision)?,
                config_sha256: parse_restart_digest(digest).ok_or(CliError::InvalidArguments)?,
                instance: parse_restart_digest(instance).ok_or(CliError::InvalidArguments)?,
            })
        }
        ["client", "linux", "--redirect-lab", "--config", config, "--journal", journal, "--port", port, "--confirm-isolated"] => {
            Ok(Command::ClientLinuxRedirectLab {
                config: config_path(config)?,
                journal: config_path(journal)?,
                port: port
                    .parse::<u16>()
                    .ok()
                    .filter(|n| *n >= 1024)
                    .ok_or(CliError::InvalidArguments)?,
            })
        }
        ["client", "linux", "--host-redirect-lab", "--config", config, "--port", port, "--confirm-disposable-local-console"] => {
            Ok(Command::ClientLinuxHostLab {
                config: config_path(config)?,
                port: port
                    .parse::<u16>()
                    .ok()
                    .filter(|n| *n >= 1024)
                    .ok_or(CliError::InvalidArguments)?,
            })
        }
        ["client", "linux", "--host-guard-rearm", "--confirm-disposable-host"] => {
            Ok(Command::ClientLinuxHostRearm)
        }
        ["client", "linux", "--host-guard-recover", "--confirm-disposable-local-console"] => {
            Ok(Command::ClientLinuxHostRecover)
        }
        ["client", "linux", "--recover-lab", "--journal", journal, "--confirm-isolated-recovery"] => {
            Ok(Command::ClientLinuxRecoverLab {
                journal: config_path(journal)?,
            })
        }
        ["client", "windivert", "--guard-holder-lab"] => Ok(Command::WinDivertGuardHolder),
        ["client", "windivert", "--scope-drop-lab", "--directory", directory, "--dll-sha256", dll, "--sys-sha256", sys, "--interface-index", interface, "--seconds", seconds, "--confirm-block"] => {
            Ok(Command::ClientWinDivertScopeDropLab {
                directory: config_path(directory)?,
                dll_sha256: parse_restart_digest(dll).ok_or(CliError::InvalidArguments)?,
                sys_sha256: parse_restart_digest(sys).ok_or(CliError::InvalidArguments)?,
                interface: interface
                    .parse::<u32>()
                    .ok()
                    .filter(|n| *n != 0)
                    .ok_or(CliError::InvalidArguments)?,
                seconds: seconds
                    .parse::<u32>()
                    .ok()
                    .filter(|n| (1..=30).contains(n))
                    .ok_or(CliError::InvalidArguments)?,
            })
        }
        ["client", "windivert", "--interface-redirect-lab", "--config", config, "--directory", directory, "--dll-sha256", dll, "--sys-sha256", sys, "--capture-interface", capture, "--carrier-interface", carrier, "--seconds", seconds, "--confirm-isolated-two-interface"] =>
        {
            let capture = capture
                .parse::<u32>()
                .ok()
                .filter(|n| *n != 0)
                .ok_or(CliError::InvalidArguments)?;
            let carrier = carrier
                .parse::<u32>()
                .ok()
                .filter(|n| *n != 0 && *n != capture)
                .ok_or(CliError::InvalidArguments)?;
            Ok(Command::ClientWinDivertInterfaceRedirectLab {
                config: config_path(config)?,
                directory: config_path(directory)?,
                dll_sha256: parse_restart_digest(dll).ok_or(CliError::InvalidArguments)?,
                sys_sha256: parse_restart_digest(sys).ok_or(CliError::InvalidArguments)?,
                capture,
                carrier,
                seconds: seconds
                    .parse::<u32>()
                    .ok()
                    .filter(|n| (5..=120).contains(n))
                    .ok_or(CliError::InvalidArguments)?,
            })
        }
        ["client", "windivert", "--redirect-lab", "--config", config, "--directory", directory, "--dll-sha256", dll, "--sys-sha256", sys, "--targets", targets, "--seconds", seconds, "--confirm-isolated"] =>
        {
            if targets.len() > 512 {
                return Err(CliError::InvalidArguments);
            }
            let targets = targets
                .split(',')
                .map(str::parse::<std::net::SocketAddr>)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| CliError::InvalidArguments)?;
            if !routing::packet::validate_redirect_lab_targets(&targets) {
                return Err(CliError::InvalidArguments);
            }
            Ok(Command::ClientWinDivertRedirectLab {
                config: config_path(config)?,
                directory: config_path(directory)?,
                dll_sha256: parse_restart_digest(dll).ok_or(CliError::InvalidArguments)?,
                sys_sha256: parse_restart_digest(sys).ok_or(CliError::InvalidArguments)?,
                targets,
                seconds: seconds
                    .parse::<u32>()
                    .ok()
                    .filter(|n| (5..=120).contains(n))
                    .ok_or(CliError::InvalidArguments)?,
            })
        }
        ["client", "windivert", "--tcp-relay-lab", "--config", config, "--directory", directory, "--dll-sha256", dll, "--sys-sha256", sys, "--target", target, "--confirm"] => {
            Ok(Command::ClientWinDivertTcpRelayLab {
                config: config_path(config)?,
                directory: config_path(directory)?,
                dll_sha256: parse_restart_digest(dll).ok_or(CliError::InvalidArguments)?,
                sys_sha256: parse_restart_digest(sys).ok_or(CliError::InvalidArguments)?,
                target: target.parse().map_err(|_| CliError::InvalidArguments)?,
            })
        }
        ["client", "windivert", "--udp-relay-lab", "--config", config, "--directory", directory, "--dll-sha256", dll, "--sys-sha256", sys, "--target", target, "--confirm"]
        | ["client", "windivert", "--udp-relay-lab", "--config", config, "--directory", directory, "--dll-sha256", dll, "--sys-sha256", sys, "--target", target, "--flows", _, "--confirm"] => {
            Ok(Command::ClientWinDivertUdpRelayLab {
                config: config_path(config)?,
                directory: config_path(directory)?,
                dll_sha256: parse_restart_digest(dll).ok_or(CliError::InvalidArguments)?,
                sys_sha256: parse_restart_digest(sys).ok_or(CliError::InvalidArguments)?,
                target: target.parse().map_err(|_| CliError::InvalidArguments)?,
                flows: if args.len() == 16 {
                    args[14]
                        .parse::<usize>()
                        .ok()
                        .filter(|n| (1..=8).contains(n))
                        .ok_or(CliError::InvalidArguments)?
                } else {
                    1
                },
            })
        }
        ["client", "windivert", "--loopback-lab", "--directory", directory, "--dll-sha256", dll, "--sys-sha256", sys, "--confirm"] => {
            Ok(Command::ClientWinDivertLoopback {
                directory: config_path(directory)?,
                dll_sha256: parse_restart_digest(dll).ok_or(CliError::InvalidArguments)?,
                sys_sha256: parse_restart_digest(sys).ok_or(CliError::InvalidArguments)?,
            })
        }
        ["client", "windivert", "--check", "--directory", directory, "--dll-sha256", dll, "--sys-sha256", sys]
        | ["client", "windivert", "--check", "--directory", directory, "--dll-sha256", dll, "--sys-sha256", sys, "--install-lab", "--confirm"] => {
            Ok(Command::ClientWinDivertCheck {
                directory: config_path(directory)?,
                dll_sha256: parse_restart_digest(dll).ok_or(CliError::InvalidArguments)?,
                sys_sha256: parse_restart_digest(sys).ok_or(CliError::InvalidArguments)?,
                install_lab: args.len() == 11,
            })
        }
        ["client", "reload", "--check", "--expected-revision", revision, "--sha256", digest] => {
            Ok(Command::ClientApply {
                expected_revision: expected_revision(revision)?,
                candidate_sha256: parse_restart_digest(digest).ok_or(CliError::InvalidArguments)?,
                apply: false,
            })
        }
        ["client", "reload", "--apply", "--expected-revision", revision, "--sha256", digest, "--confirm"] => {
            Ok(Command::ClientApply {
                expected_revision: expected_revision(revision)?,
                candidate_sha256: parse_restart_digest(digest).ok_or(CliError::InvalidArguments)?,
                apply: true,
            })
        }
        ["client", "proxy", "--status"] => Ok(Command::ClientProxyStatus),
        ["client", "proxy", "--recover", "--confirm"] => Ok(Command::ClientProxyRecover),
        ["config", "validate", "--config", path] => Ok(Command::ConfigValidate {
            config: config_path(path)?,
        }),
        _ => Err(CliError::InvalidArguments),
    }
}

const HELP: &str = "Theia 0.1.0 (SmartTheia H2 server inbound, H3 inbound, client and server management)\n\
Usage:\n\
  theia --help | --version\n\
  theia tui [--role server|client] [--config <path>]\n\
  theia server run --config <path>\n\
  theia server status                # read-only Linux opt-in IPC\n\
  theia server reload --check        # read-only compatibility check\n\
  theia server restart --check       # read-only restart readiness; never commits\n\
  theia server tls fingerprint --config <path>  # read-only PEM fingerprint\n\
  theia server tls rollback --check   # in-memory rollback readiness, 300s window\n\
  theia server tls rollback --apply --expected-revision N --confirm\n\
  theia server restart --apply --expected-revision N --sha256 HEX --tls-sha256 PEMHEX --confirm\n\
  theia server quota --check         # read-only occupancy-aware quota validation\n\
  theia server quota --apply --expected-revision N --sha256 HEX --confirm\n\
  theia server reload --expected-revision N  # Linux CAS auth Apply\n\
  theia client run --config <path>\n\
  theia client run --config <path> --system-proxy --confirm  # Windows only: scoped WinINet CAS\n\
  theia client proxy --status             # Windows read-only proxy ownership status\n\
  theia client proxy --recover --confirm  # Windows crash recovery, CAS only\n\
  theia config validate --config <path>\n\
  theia anti-dpi validate --config <path>   # standalone config, offline\n\
  theia anti-dpi preflight --config <path>  # standalone policy/DAT, offline\n\
  theia anti-dpi tun-recover [--confirm HEX]  # elevated offline recovery\n\
  theia anti-dpi tui [--config PATH]\n\
  theia anti-dpi status --config PATH\n\
  theia anti-dpi live-apply --config PATH --instance HEX --revision N --policy HEX --confirm HEX\n\
  theia anti-dpi disconnect --config PATH --instance HEX --revision N --policy HEX\n\
  theia anti-dpi enroll --config PATH [--confirm HEX]\n\
  theia anti-dpi apply --config PATH [--confirm HEX]\n\
  theia anti-dpi connect --config PATH [--confirm HEX]  # Windows development Pass/Modify/Drop\n\
  theia anti-dpi diagnose --config PATH [--overlay PATH] --domains HOST[,HOST] [--confirm HEX] [--anonymous]\n\
  theia trust --help                  # offline candidate, no runtime Apply\n\
  theia reference --help              # consented reference health checks\n\
  theia reality --help                # guarded identity and enrollment\n\
\n--help, --version, config validate, server run and client run (H2/H3/auto) are implemented.\n\
Client requires tls_ca PEM bundle. Windows system proxy requires explicitly confirmed Connect (CLI --system-proxy --confirm or TUI) and live bound listeners; normal client run and TUI import never alter OS proxy.";

/// Synchronous introspection/config validation. Server startup is async in the binary.
pub fn help(topic: Option<&str>) -> Result<&'static str, CliError> {
    match topic {
        None => Ok(HELP),
        Some("tui") => {
            Ok("Usage: theia tui [--role server|client] [--config <path>]\nWith role+config, edit 3 non-secret fields per existing record; server panel u creates a user with an inbound grant and one-time URI only after save; no runtime reload or OS proxy changes.")
        }
        Some("server") => {
            Ok("Usage: theia server run --config <path> | theia server status | theia server reload --check | theia server restart --check | theia server tls fingerprint --config <path> | theia server tls rollback --check | theia server tls rollback --apply --expected-revision N --confirm | theia server restart --apply --expected-revision N --sha256 HEX --tls-sha256 PEMHEX --confirm | theia server quota --check | theia server quota --apply --expected-revision N --sha256 HEX --confirm | theia server reload --apply --expected-revision N --sha256 HEX --confirm | theia server auth rollback --check | theia server auth rollback --apply --expected-revision N --confirm\nQuota CAS resizes only two session/connection caps, retaining all held permits and denying new admissions while over the decreased cap. All other config, TLS identity bytes, grants, user roster and listener addresses must remain unchanged. Requires private Linux/Windows IPC and exact saved SHA256 TOML; lost ACK is indeterminate, query status. Restart-only fresh-port/TLS cutover uses a separate confirmed dual-digest command; the old TOML-only restart syntax is rejected.")
        }
        Some("client") if !cfg!(feature = "native-ingress-lab") => {
            Ok("Usage: theia client run --config <path> [--system-proxy --confirm]\ntheia client status\ntheia client lifecycle\ntheia client disconnect --expected-revision N --sha256 HEX --instance HEX --confirm\ntheia client reload --check --expected-revision N --sha256 HEX\ntheia client reload --apply --expected-revision N --sha256 HEX --confirm\ntheia client proxy --status\ntheia client proxy --recover --confirm\nWindows only: explicitly opt in to user WinINet HTTP(S) proxy after binding local HTTP/SOCKS5 listeners. Saved ingress_mode=system_proxy alone never starts a connection. Snapshot+durable journal, conditional restore on Ctrl+C/normal stop, explicit CAS recovery after crash. Never overwrites foreign proxy changes. CLI flags and TUI import alone never apply OS changes.")
        }
        Some("client") => {
            Ok("Usage: theia client run --config <path> [--system-proxy --confirm]\ntheia client status\ntheia client lifecycle\ntheia client disconnect --expected-revision N --sha256 HEX --instance HEX --confirm\ntheia client reload --check --expected-revision N --sha256 HEX\ntheia client reload --apply --expected-revision N --sha256 HEX --confirm\ntheia client windivert --check --directory DIR --dll-sha256 HEX --sys-sha256 HEX [--install-lab --confirm]\ntheia client windivert --loopback-lab --directory DIR --dll-sha256 HEX --sys-sha256 HEX --confirm\ntheia client windivert --scope-drop-lab --directory DIR --dll-sha256 HEX --sys-sha256 HEX --interface-index N --seconds 1..30 --confirm-block (isolated local console only; drops all outbound IP on interface)\ntheia client windivert --redirect-lab --config PATH --directory DIR --dll-sha256 HEX --sys-sha256 HEX --targets IP:PORT[,IP:PORT] --seconds 5..120 --confirm-isolated\ntheia client windivert --tcp-relay-lab --config PATH --directory DIR --dll-sha256 HEX --sys-sha256 HEX --target IP:PORT --confirm\ntheia client windivert --udp-relay-lab --config PATH --directory DIR --dll-sha256 HEX --sys-sha256 HEX --target IP:PORT [--flows 1..8] --confirm\ntheia client windivert --interface-redirect-lab --config PATH --directory DIR --dll-sha256 HEX --sys-sha256 HEX --capture-interface N --carrier-interface N --seconds 5..120 --confirm-isolated-two-interface\ntheia client linux --host-redirect-lab --config PATH --port N --confirm-disposable-local-console\ntheia client linux --host-guard-rearm --confirm-disposable-host\ntheia client linux --host-guard-recover --confirm-disposable-local-console\ntheia client proxy --status\ntheia client proxy --recover --confirm\nWindows only: explicitly opt in to user WinINet HTTP(S) proxy after binding local HTTP/SOCKS5 listeners. Saved ingress_mode=system_proxy alone never starts a connection. Snapshot+durable journal, conditional restore on Ctrl+C/normal stop, explicit CAS recovery after crash. Never overwrites foreign proxy changes. CLI flags and TUI import alone never apply OS changes.")
        }
        Some("anti-dpi") => Ok("Usage: theia anti-dpi validate --config <path> | theia anti-dpi preflight --config <path> | theia anti-dpi catalog [--overlay <path>] | theia anti-dpi diagnose --config PATH [--overlay PATH] --domains HOST[,HOST] [--confirm HEX] [--anonymous]\nCommands: tui [--config PATH]; tun-disconnect [--confirm HEX] (explicit TUN scope release); tun-recover [--confirm HEX] (elevated offline recovery; explicit scope release); status --config PATH; live-apply/disconnect require exact --instance HEX --revision N --policy HEX (live-apply also --confirm HEX); enroll/apply/connect --config PATH [--confirm HEX]. Enroll/Apply are offline; Connect requires an applied policy and explicit consent. Windows development Pass/Modify/Drop; experimental standalone Modify requires explicit consent. Validation, catalogue and unconfirmed diagnostic preview are offline. Use all to select the entire enabled catalogue within limits. Confirm the exact preview digest to run bounded Windows diagnostics without altering OS proxy settings. Use diagnose-owned instead of diagnose to use the current owner via IPC; uses the owner's fixed overlay and binds confirmation to its instance/revision. No VPS; experimental standalone strategies do not constitute independent acceptance."),
        #[cfg(feature = "client-runtime")]
        Some("trust") => Ok(descriptor_cli::HELP),
        #[cfg(feature = "server-runtime")]
        Some("reference") => Ok(reference_cli::HELP),
        Some("reality") => Ok(reality_cli::HELP),
        Some("config") => {
            Ok("Usage: theia config validate --config <path>\nValidate TOML v1 without reading secret values.")
        }
        Some(_) => Err(CliError::InvalidArguments),
    }
}

pub fn version() -> &'static str {
    concat!("theia ", env!("CARGO_PKG_VERSION"))
}

pub fn validate_config(path: &Path) -> Result<&'static str, CliError> {
    config::read_file(path).map_err(CliError::Config)?;
    Ok("configuration structurally valid (secret/file existence not checked)")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(words: &[&str]) -> Result<Command, CliError> {
        parse(
            &words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    #[cfg(feature = "native-ingress-lab")]
    #[test]
    fn windivert_scope_drop_requires_exact_interface_duration_and_block_consent() {
        let dll = "ab".repeat(32);
        let sys = "cd".repeat(32);
        let mut args = [
            "client",
            "windivert",
            "--scope-drop-lab",
            "--directory",
            "C:/Theia/WinDivert",
            "--dll-sha256",
            &dll,
            "--sys-sha256",
            &sys,
            "--interface-index",
            "7",
            "--seconds",
            "10",
            "--confirm-block",
        ];
        assert!(matches!(
            command(&args),
            Ok(Command::ClientWinDivertScopeDropLab {
                interface: 7,
                seconds: 10,
                ..
            })
        ));
        assert!(command(&args[..13]).is_err());
        args[13] = "--confirm";
        assert!(command(&args).is_err());
        args[13] = "--confirm-block";
        args[10] = "0";
        assert!(command(&args).is_err());
        args[10] = "7";
        args[12] = "31";
        assert!(command(&args).is_err());
        args[12] = "0";
        assert!(command(&args).is_err());
    }
    #[cfg(feature = "native-ingress-lab")]
    #[test]
    fn linux_redirect_lab_requires_explicit_isolated_consent() {
        let mut args = [
            "client",
            "linux",
            "--redirect-lab",
            "--config",
            "client.toml",
            "--journal",
            "/private/guard.toml",
            "--port",
            "49001",
            "--confirm-isolated",
        ];
        assert!(matches!(
            command(&args),
            Ok(Command::ClientLinuxRedirectLab { port: 49001, .. })
        ));
        assert!(command(&args[..9]).is_err());
        args[8] = "0";
        assert!(command(&args).is_err());
        args[8] = "53";
        assert!(command(&args).is_err());
        assert!(matches!(
            command(&[
                "client",
                "linux",
                "--recover-lab",
                "--journal",
                "/private/guard.toml",
                "--confirm-isolated-recovery"
            ]),
            Ok(Command::ClientLinuxRecoverLab { .. })
        ));
        assert!(command(&[
            "client",
            "linux",
            "--recover-lab",
            "--journal",
            "/private/guard.toml"
        ])
        .is_err());
    }
    #[test]
    fn interface_redirect_requires_distinct_explicit_devices() {
        let dll = "ab".repeat(32);
        let sys = "cd".repeat(32);
        let mut args = [
            "client",
            "windivert",
            "--interface-redirect-lab",
            "--config",
            "client.toml",
            "--directory",
            "C:/Theia/WinDivert",
            "--dll-sha256",
            &dll,
            "--sys-sha256",
            &sys,
            "--capture-interface",
            "3",
            "--carrier-interface",
            "4",
            "--seconds",
            "30",
            "--confirm-isolated-two-interface",
        ];
        assert!(matches!(
            command(&args),
            Ok(Command::ClientWinDivertInterfaceRedirectLab {
                capture: 3,
                carrier: 4,
                ..
            })
        ));
        assert!(command(&args[..17]).is_err());
        args[14] = "3";
        assert!(command(&args).is_err());
        args[14] = "0";
        assert!(command(&args).is_err());
    }
    #[cfg(feature = "native-ingress-lab")]
    #[test]
    fn windivert_redirect_lab_requires_literal_reviewed_targets_and_duration() {
        let dll = "ab".repeat(32);
        let sys = "cd".repeat(32);
        let mut args = [
            "client",
            "windivert",
            "--redirect-lab",
            "--config",
            "client.toml",
            "--directory",
            "C:/Theia/WinDivert",
            "--dll-sha256",
            &dll,
            "--sys-sha256",
            &sys,
            "--targets",
            "192.0.2.1:443,[2001:db8::1]:8443",
            "--seconds",
            "30",
            "--confirm-isolated",
        ];
        assert!(
            matches!(command(&args),Ok(Command::ClientWinDivertRedirectLab{targets,seconds:30,..}) if targets.len()==2)
        );
        assert!(command(&args[..15]).is_err());
        args[12] = "example.org:443";
        assert!(command(&args).is_err());
        args[12] = "192.0.2.1:443,192.0.2.1:443";
        assert!(command(&args).is_err());
        args[12] = "192.0.2.1:443";
        args[14] = "121";
        assert!(command(&args).is_err());
    }
    #[cfg(feature = "native-ingress-lab")]
    #[test]
    fn windivert_relay_lab_requires_confirm_and_literal_target() {
        let dll = "ab".repeat(32);
        let sys = "cd".repeat(32);
        let args = [
            "client",
            "windivert",
            "--udp-relay-lab",
            "--config",
            "client.toml",
            "--directory",
            "C:/Theia/WinDivert",
            "--dll-sha256",
            &dll,
            "--sys-sha256",
            &sys,
            "--target",
            "192.0.2.1:443",
            "--confirm",
        ];
        assert!(
            matches!(command(&args),Ok(Command::ClientWinDivertUdpRelayLab {target,..}) if target=="192.0.2.1:443".parse().unwrap())
        );
        assert!(command(&args[..13]).is_err());
        let mut tcp = args;
        tcp[2] = "--tcp-relay-lab";
        assert!(
            matches!(command(&tcp),Ok(Command::ClientWinDivertTcpRelayLab {target,..}) if target=="192.0.2.1:443".parse().unwrap())
        );
        assert!(command(&tcp[..13]).is_err());
        tcp[12] = "example.org:443";
        assert!(command(&tcp).is_err());
        let mut multi = args[..13].to_vec();
        multi.extend(["--flows", "8", "--confirm"]);
        assert!(matches!(
            command(&multi),
            Ok(Command::ClientWinDivertUdpRelayLab { flows: 8, .. })
        ));
        multi[14] = "9";
        assert!(command(&multi).is_err());
        multi[14] = "0";
        assert!(command(&multi).is_err());
        let mut bad = args;
        bad[12] = "example.org:443";
        assert!(command(&bad).is_err());
        let local = [
            "client",
            "windivert",
            "--loopback-lab",
            "--directory",
            "C:/Theia/WinDivert",
            "--dll-sha256",
            &dll,
            "--sys-sha256",
            &sys,
            "--confirm",
        ];
        assert!(matches!(
            command(&local),
            Ok(Command::ClientWinDivertLoopback { .. })
        ));
        assert!(command(&local[..9]).is_err());
    }

    #[cfg(feature = "native-ingress-lab")]
    #[test]
    fn windivert_check_requires_explicit_pins_and_install_confirmation() {
        let dll = "ab".repeat(32);
        let sys = "cd".repeat(32);
        let args = [
            "client",
            "windivert",
            "--check",
            "--directory",
            "C:/Theia/WinDivert",
            "--dll-sha256",
            &dll,
            "--sys-sha256",
            &sys,
        ];
        assert_eq!(
            command(&args),
            Ok(Command::ClientWinDivertCheck {
                directory: "C:/Theia/WinDivert".into(),
                dll_sha256: [0xab; 32],
                sys_sha256: [0xcd; 32],
                install_lab: false,
            })
        );
        let mut install = args.to_vec();
        install.push("--install-lab");
        assert!(command(&install).is_err());
        install.push("--confirm");
        assert!(matches!(
            command(&install),
            Ok(Command::ClientWinDivertCheck {
                install_lab: true,
                ..
            })
        ));
        install.push("--confirm");
        assert!(command(&install).is_err());
        assert!(command(&args[..8]).is_err());
        let mut invalid = args;
        invalid[6] = "invalid";
        assert!(command(&invalid).is_err());
    }

    #[cfg(not(feature = "native-ingress-lab"))]
    #[test]
    fn mvp_build_refuses_native_laboratories_without_side_effects() {
        for backend in ["linux", "windivert"] {
            assert!(matches!(
                command(&["client", backend, "--check"]),
                Err(CliError::NotImplemented(_))
            ));
            assert!(!help(Some("client")).unwrap().contains(backend));
        }
        assert!(help(Some("client")).unwrap().contains("--system-proxy"));
    }

    #[test]
    fn help_and_version_are_available_without_side_effects() {
        assert_eq!(command(&["--help"]), Ok(Command::Help(None)));
        assert_eq!(command(&["-h"]), Ok(Command::Help(None)));
        assert_eq!(command(&["--version"]), Ok(Command::Version));
        assert!(version().starts_with("theia "));
        assert!(help(None).unwrap().contains("H2 server inbound"));
        assert_eq!(help(Some("unknown")), Err(CliError::InvalidArguments));
    }

    #[test]
    fn quota_apply_requires_canonical_digest_and_explicit_confirmation() {
        let digest = "ab".repeat(32);
        assert_eq!(
            command(&["server", "quota", "--check"]),
            Ok(Command::ServerCheckQuota)
        );
        assert_eq!(
            command(&[
                "server",
                "quota",
                "--apply",
                "--expected-revision",
                "3",
                "--sha256",
                &digest,
                "--confirm"
            ]),
            Ok(Command::ServerApplyQuota {
                expected_revision: 3,
                candidate_sha256: [0xabu8; 32],
            })
        );
        for bad in ["0", "03", "+3", "-3", "3x"] {
            assert_eq!(
                command(&[
                    "server",
                    "quota",
                    "--apply",
                    "--expected-revision",
                    bad,
                    "--sha256",
                    &digest,
                    "--confirm"
                ]),
                Err(CliError::InvalidArguments)
            );
        }
        assert_eq!(
            command(&[
                "server",
                "quota",
                "--apply",
                "--expected-revision",
                "3",
                "--sha256",
                &digest
            ]),
            Err(CliError::InvalidArguments)
        );
        assert_eq!(
            command(&[
                "server",
                "quota",
                "--apply",
                "--expected-revision",
                "3",
                "--sha256",
                &"AB".repeat(32),
                "--confirm"
            ]),
            Err(CliError::InvalidArguments)
        );
    }

    #[test]
    fn tls_rollback_needs_explicit_confirmation_and_canonical_cas_revision() {
        assert_eq!(
            command(&["server", "tls", "rollback", "--check"]),
            Ok(Command::ServerTlsRollbackCheck),
        );
        assert_eq!(
            command(&[
                "server",
                "tls",
                "rollback",
                "--apply",
                "--expected-revision",
                "3",
                "--confirm",
            ]),
            Ok(Command::ServerTlsRollbackApply {
                expected_revision: 3
            }),
        );
        for bad in ["0", "03", "+3", "-3", "3x", "18446744073709551616"] {
            assert_eq!(
                command(&[
                    "server",
                    "tls",
                    "rollback",
                    "--apply",
                    "--expected-revision",
                    bad,
                    "--confirm",
                ]),
                Err(CliError::InvalidArguments),
            );
        }
        assert_eq!(
            command(&[
                "server",
                "tls",
                "rollback",
                "--apply",
                "--expected-revision",
                "3",
            ]),
            Err(CliError::InvalidArguments),
            "an unconfirmed TLS rollback must never be executable",
        );
        assert_eq!(
            command(&[
                "server",
                "tls",
                "rollback",
                "--apply",
                "--expected-revision",
                "3",
                "--confirm",
                "--force",
            ]),
            Err(CliError::InvalidArguments),
        );
    }

    #[test]
    fn restart_requires_pin_of_actual_tls_pem_bytes_and_canonical_digest() {
        let hex = "ab".repeat(32);
        assert_eq!(
            command(&[
                "server",
                "tls",
                "fingerprint",
                "--config",
                "/tmp/server.toml"
            ]),
            Ok(Command::ServerTlsFingerprint {
                config: "/tmp/server.toml".into(),
            })
        );
        assert_eq!(
            command(&[
                "server",
                "restart",
                "--apply",
                "--expected-revision",
                "7",
                "--sha256",
                &hex,
                "--tls-sha256",
                &hex,
                "--confirm",
            ]),
            Ok(Command::ServerApplyRestart {
                expected_revision: 7,
                candidate_sha256: [0xab; 32],
                tls_sha256: [0xab; 32],
            })
        );
        assert_eq!(
            command(&[
                "server",
                "restart",
                "--apply",
                "--expected-revision",
                "7",
                "--sha256",
                &hex,
                "--confirm",
            ]),
            Err(CliError::InvalidArguments),
            "old TOML-only restart Apply must fail closed"
        );
        assert_eq!(
            command(&[
                "server",
                "restart",
                "--apply",
                "--expected-revision",
                "7",
                "--sha256",
                &hex,
                "--tls-sha256",
                &"AB".repeat(32),
                "--confirm",
            ]),
            Err(CliError::InvalidArguments)
        );
    }

    #[test]
    fn supervised_restart_requires_explicit_confirmation_and_exact_sha256() {
        let digest = "ab".repeat(32);
        let run = |rev: &str, document: &str, tls: &str, confirm: bool| {
            let mut args = vec![
                "server",
                "restart",
                "--apply",
                "--expected-revision",
                rev,
                "--sha256",
                document,
                "--tls-sha256",
                tls,
            ];
            if confirm {
                args.push("--confirm");
            }
            command(&args)
        };
        assert_eq!(
            run("7", &digest, &digest, true),
            Ok(Command::ServerApplyRestart {
                expected_revision: 7,
                candidate_sha256: [0xabu8; 32],
                tls_sha256: [0xabu8; 32],
            })
        );
        for wrong in ["0", "07", "-1", "+1", "1x", "18446744073709551616"] {
            assert_eq!(
                run(wrong, &digest, &digest, true),
                Err(CliError::InvalidArguments)
            );
        }
        for wrong in [
            "AB".repeat(32),
            "ab".repeat(31),
            format!("{}f", digest),
            "xx".repeat(32),
        ] {
            assert_eq!(
                run("7", &wrong, &digest, true),
                Err(CliError::InvalidArguments)
            );
            assert_eq!(
                run("7", &digest, &wrong, true),
                Err(CliError::InvalidArguments)
            );
        }
        assert_eq!(
            run("7", &digest, &digest, false),
            Err(CliError::InvalidArguments)
        );
    }

    #[test]
    fn only_explicit_tui_roles_are_accepted() {
        assert_eq!(command(&[]), Ok(Command::Tui { role: None }));
        assert_eq!(command(&["tui"]), Ok(Command::Tui { role: None }));
        assert_eq!(
            command(&["tui", "--role", "server"]),
            Ok(Command::Tui {
                role: Some(Role::Server)
            })
        );
        assert_eq!(
            command(&["tui", "--role", "client"]),
            Ok(Command::Tui {
                role: Some(Role::Client)
            })
        );
        assert_eq!(
            command(&["tui", "--role", "client", "--config", "client.toml"]),
            Ok(Command::TuiEdit {
                role: Role::Client,
                config: "client.toml".into(),
            })
        );
        assert_eq!(
            command(&["tui", "--config", "server.toml", "--role", "server"]),
            Ok(Command::TuiEdit {
                role: Role::Server,
                config: "server.toml".into(),
            })
        );
        assert_eq!(
            command(&["tui", "--config", "client.toml"]),
            Err(CliError::InvalidArguments)
        );
        assert_eq!(
            command(&["tui", "--role", "client", "--config", ""]),
            Err(CliError::InvalidConfigPath)
        );
        assert_eq!(
            command(&["tui", "--role", "admin"]),
            Err(CliError::InvalidRole)
        );
        assert_eq!(
            command(&["tui", "--role", "server", "--role", "client"]),
            Err(CliError::InvalidArguments)
        );
    }

    #[test]
    fn client_disconnect_requires_explicit_instance_revision_and_confirmation() {
        let digest = "ab".repeat(32);
        let nonce = "cd".repeat(32);
        let args = [
            "client",
            "disconnect",
            "--expected-revision",
            "1",
            "--sha256",
            &digest,
            "--instance",
            &nonce,
            "--confirm",
        ];
        assert_eq!(
            command(&args),
            Ok(Command::ClientDisconnect {
                expected_revision: 1,
                config_sha256: [0xab; 32],
                instance: [0xcd; 32]
            })
        );
        assert!(command(&args[..8]).is_err());
        assert_eq!(
            command(&["client", "lifecycle"]),
            Ok(Command::ClientLifecycle)
        );
    }

    #[test]
    fn wininet_system_proxy_requires_independent_confirmation_and_recovery_is_explicit() {
        assert_eq!(
            command(&[
                "client",
                "run",
                "--config",
                "client.toml",
                "--system-proxy",
                "--confirm"
            ]),
            Ok(Command::ClientRunSystemProxy {
                config: "client.toml".into()
            })
        );
        assert_eq!(
            command(&["client", "proxy", "--status"]),
            Ok(Command::ClientProxyStatus)
        );
        assert_eq!(
            command(&["client", "proxy", "--recover", "--confirm"]),
            Ok(Command::ClientProxyRecover)
        );
        for invalid in [
            vec!["client", "run", "--config", "client.toml", "--system-proxy"],
            vec!["client", "run", "--system-proxy", "--config", "client.toml"],
            vec!["client", "run", "--config", "client.toml", "--confirm"],
            vec!["client", "proxy", "--recover"],
            vec!["client", "proxy", "--force"],
            vec![
                "server",
                "run",
                "--config",
                "server.toml",
                "--system-proxy",
                "--confirm",
            ],
        ] {
            assert_eq!(command(&invalid), Err(CliError::InvalidArguments));
        }
    }

    #[test]
    fn recognizes_both_headless_roles_and_config_validation() {
        assert_eq!(command(&["server", "status"]), Ok(Command::ServerStatus));
        assert_eq!(
            command(&["server", "reload", "--check"]),
            Ok(Command::ServerCheckReload)
        );
        assert_eq!(
            command(&["server", "reload", "--expected-revision", "1"]),
            Ok(Command::ServerApplyReload {
                expected_revision: 1
            })
        );
        for invalid in ["0", "01", "-1", "+1", "1x", "18446744073709551616"] {
            assert_eq!(
                command(&["server", "reload", "--expected-revision", invalid]),
                Err(CliError::InvalidArguments)
            );
        }
        assert_eq!(
            command(&["server", "reload"]),
            Err(CliError::InvalidArguments)
        );
        assert_eq!(
            command(&["server", "run", "--config", "server.toml"]),
            Ok(Command::ServerRun {
                config: "server.toml".into()
            })
        );
        assert_eq!(
            command(&["client", "run", "--config", "client.toml"]),
            Ok(Command::ClientRun {
                config: "client.toml".into()
            })
        );
        assert_eq!(
            command(&["config", "validate", "--config", "a.toml"]),
            Ok(Command::ConfigValidate {
                config: "a.toml".into()
            })
        );
    }

    #[test]
    fn missing_paths_and_unknown_options_are_errors() {
        for words in [
            vec!["server", "run"],
            vec!["client", "run", "--config"],
            vec!["config", "validate", "--config", "a.toml", "--verbose"],
            vec!["server", "start", "--config", "a.toml"],
            vec!["--unknown"],
        ] {
            assert_eq!(command(&words), Err(CliError::InvalidArguments));
        }
        assert_eq!(
            command(&["server", "run", "--config", ""]),
            Err(CliError::InvalidConfigPath)
        );
        assert_eq!(
            command(&["client", "run", "--config", "--help"]),
            Err(CliError::InvalidConfigPath)
        );
    }
}
