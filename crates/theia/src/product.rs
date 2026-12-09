//! Product-specific command boundary. The executable fixes the product at
//! compile time; argv[0], the filesystem and configuration cannot select it.
use crate::{config, help, parse, CliError, Command, Role};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Product {
    Client,
    Server,
}

impl Product {
    pub fn name(self) -> &'static str {
        match self {
            Self::Client => "theia-client",
            Self::Server => "theia-server",
        }
    }

    pub fn role(self) -> Role {
        match self {
            Self::Client => Role::Client,
            Self::Server => Role::Server,
        }
    }

    fn allows_topic(self, topic: &str) -> bool {
        match topic {
            "tui" | "config" | "reality" => true,
            "client" | "anti-dpi" | "trust" => self == Self::Client,
            "server" | "reference" => self == Self::Server,
            _ => false,
        }
    }

    fn allows_reality(self, subcommand: &str) -> bool {
        match self {
            Self::Client => matches!(
                subcommand,
                "credential-refresh-preview"
                    | "credential-refresh-save"
                    | "registered-status"
                    | "register-client-preview"
                    | "register-client-save"
                    | "reenroll-preview"
                    | "reenroll-save"
                    | "preview-import"
                    | "import"
                    | "inspect"
                    | "promotion-preview"
                    | "promotion-apply"
                    | "recovery-preview"
                    | "recovery-apply"
            ),
            Self::Server => matches!(
                subcommand,
                "registered-status"
                    | "register-server-preview"
                    | "register-server-save"
                    | "provision-preview"
                    | "provision-inspect"
                    | "provision-apply"
                    | "admission-new"
                    | "admission-check"
                    | "identity-new"
                    | "descriptor-new"
                    | "descriptor-refresh"
                    | "invite-public"
                    | "invite-issued"
                    | "publish-new"
                    | "publish-status"
                    | "publish-refresh"
                    | "failover-preview"
                    | "failover-apply"
                    | "rotation-stage"
                    | "rotation-promote"
                    | "publish-export"
                    | "successor-export"
            ),
        }
    }

    /// Reject known foreign command namespaces before diagnostic file creation.
    /// Malformed local or unknown syntax still uses normal diagnostic handling.
    pub(crate) fn foreign_prefix(self, args: &[String]) -> bool {
        match args.first().map(String::as_str) {
            Some(topic @ ("server" | "reference" | "client" | "anti-dpi" | "trust")) => {
                !self.allows_topic(topic)
            }
            Some("tui") => args.windows(2).any(|pair| {
                pair[0] == "--role"
                    && match self {
                        Self::Client => pair[1] == "server",
                        Self::Server => pair[1] == "client",
                    }
            }),
            Some("reality") => args.get(1).is_some_and(|verb| {
                let other = match self {
                    Self::Client => Self::Server,
                    Self::Server => Self::Client,
                };
                other.allows_reality(verb) && !self.allows_reality(verb)
            }),
            _ => false,
        }
    }

    pub fn parse(self, args: &[String]) -> Result<Command, CliError> {
        if !self.role().compiled() {
            return Err(CliError::InvalidArguments);
        }
        if self.foreign_prefix(args) {
            return Err(CliError::InvalidArguments);
        }
        let command = parse(args)?;
        let allowed = match &command {
            #[cfg(feature = "client-runtime")]
            Command::Trust(..) => self == Self::Client,
            #[cfg(feature = "server-runtime")]
            Command::Reference(..) => self == Self::Server,
            Command::AntiDpiValidate { .. }
            | Command::AntiDpiTui { .. }
            | Command::AntiDpiStatus { .. }
            | Command::AntiDpiChange { .. }
            | Command::AntiDpiApply { .. }
            | Command::AntiDpiTunService
            | Command::AntiDpiTunDisconnect { .. }
            | Command::AntiDpiTunRecover { .. }
            | Command::AntiDpiConnect { .. }
            | Command::AntiDpiPreflight { .. }
            | Command::AntiDpiCatalog { .. }
            | Command::AntiDpiDiagnostic { .. }
            | Command::ClientRun { .. }
            | Command::ClientRunSystemProxy { .. }
            | Command::ClientStatus
            | Command::ClientLifecycle
            | Command::ClientDisconnect { .. }
            | Command::ClientLinuxRedirectLab { .. }
            | Command::ClientLinuxRecoverLab { .. }
            | Command::ClientLinuxHostLab { .. }
            | Command::ClientLinuxHostRearm
            | Command::ClientLinuxHostRecover
            | Command::WinDivertGuardHolder
            | Command::ClientWinDivertScopeDropLab { .. }
            | Command::ClientWinDivertRedirectLab { .. }
            | Command::ClientWinDivertInterfaceRedirectLab { .. }
            | Command::ClientWinDivertTcpRelayLab { .. }
            | Command::ClientWinDivertUdpRelayLab { .. }
            | Command::ClientWinDivertLoopback { .. }
            | Command::ClientWinDivertCheck { .. }
            | Command::ClientApply { .. }
            | Command::ClientProxyStatus
            | Command::ClientProxyRecover => self == Self::Client,
            Command::ServerRun { .. }
            | Command::ServerStatus
            | Command::ServerCheckReload
            | Command::ServerCheckRestart
            | Command::ServerTlsFingerprint { .. }
            | Command::ServerTlsRollbackCheck
            | Command::ServerTlsRollbackApply { .. }
            | Command::ServerCheckQuota
            | Command::ServerApplyQuota { .. }
            | Command::ServerApplyRestart { .. }
            | Command::ServerApplyReload { .. }
            | Command::ServerApplyReloadBound { .. }
            | Command::ServerAuthRollbackCheck
            | Command::ServerAuthRollbackApply { .. }
            | Command::ServerRestartRollbackCheck
            | Command::ServerRestartRollbackApply { .. } => self == Self::Server,
            Command::Reality(_) => args.get(1).is_some_and(|verb| self.allows_reality(verb)),
            Command::Tui { role } => role.is_none_or(|role| role == self.role()),
            Command::TuiEdit { role, .. } => *role == self.role(),
            Command::Help(topic) => topic.is_none_or(|topic| self.allows_topic(topic)),
            Command::Version | Command::ConfigValidate { .. } => true,
        };
        if !allowed {
            return Err(CliError::InvalidArguments);
        }
        Ok(command)
    }

    /// The generic TOML validator must not accept the other product's document.
    pub fn validate(self, path: &Path) -> Result<&'static str, CliError> {
        if !self.role().compiled() {
            return Err(CliError::InvalidRole);
        }
        let config = config::read_file(path).map_err(CliError::Config)?;
        if !matches!(
            (self, config),
            (Self::Client, config::Config::Client(_)) | (Self::Server, config::Config::Server(_))
        ) {
            return Err(CliError::InvalidRole);
        }
        Ok("configuration structurally valid (secret/file existence not checked)")
    }

    pub fn help(self, topic: Option<&str>) -> Result<String, CliError> {
        if !self.role().compiled() {
            return Err(CliError::InvalidArguments);
        }
        let name = self.name();
        match topic {
            None => {
                let topics = match self {
                    Self::Client => "client, anti-dpi, trust, reality, config, tui",
                    Self::Server => "server, reference, reality, config, tui",
                };
                Ok(format!("{name} {}\nUsage: {name} [tui | --help | --version]\nTopics: {topics}\nRun {name} <topic> --help for commands.", env!("CARGO_PKG_VERSION")))
            }
            Some("tui") => {
                let role = match self {
                    Self::Client => "client",
                    Self::Server => "server",
                };
                Ok(format!("Usage: {name} tui [--role {role} [--config PATH]]"))
            }
            Some(topic) if self.allows_topic(topic) => {
                let source = help(Some(topic))?;
                let lines = source
                    .lines()
                    .filter(|line| {
                        if topic != "reality" {
                            return true;
                        }
                        line.strip_prefix("theia reality ")
                            .and_then(|line| line.split_whitespace().next())
                            .is_none_or(|verb| self.allows_reality(verb))
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                Ok(lines.replace("theia ", &format!("{name} ")))
            }
            _ => Err(CliError::InvalidArguments),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(feature = "server-runtime", feature = "client-runtime"))]
    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn unavailable_product_cannot_parse_help_or_validate() {
        for product in [Product::Client, Product::Server] {
            if product.role().compiled() {
                assert!(product.parse(&["--version".into()]).is_ok());
                assert!(product.help(None).is_ok());
            } else {
                assert_eq!(
                    product.parse(&["--version".into()]),
                    Err(CliError::InvalidArguments)
                );
                assert_eq!(product.help(None), Err(CliError::InvalidArguments));
                assert_eq!(
                    product.validate(Path::new("must-not-be-read.toml")),
                    Err(CliError::InvalidRole)
                );
            }
        }
    }

    #[cfg(all(feature = "server-runtime", feature = "client-runtime"))]
    #[test]
    fn product_rejects_foreign_commands_and_help_without_reading_paths() {
        let missing = if cfg!(windows) {
            r"C:\missing"
        } else {
            "/missing"
        };
        for words in [
            &["server", "run", "--config", "missing.toml"][..],
            &["server", "status"],
            &["server", "--help"],
            &["tui", "--role", "server"],
            &["reality", "provision-preview", "--health", missing],
        ] {
            assert!(Product::Client.parse(&args(words)).is_err(), "{words:?}");
            assert!(Product::Server.parse(&args(words)).is_ok(), "{words:?}");
        }
        for words in [
            &["client", "status"][..],
            &["anti-dpi", "tun-owner-service"],
            &["anti-dpi", "--help"],
            &["tui", "--role", "client"],
            &["reality", "preview-import", "--invitation", missing],
        ] {
            assert!(Product::Server.parse(&args(words)).is_err(), "{words:?}");
            assert!(Product::Client.parse(&args(words)).is_ok(), "{words:?}");
        }
        assert!(!Product::Client
            .help(None)
            .unwrap()
            .contains("server, reference"));
        assert!(!Product::Server.help(None).unwrap().contains("anti-dpi"));
    }
}
