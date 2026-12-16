//! Pure routing configuration, pinned dataset identifiers and revision checks.
use crate::explicit_file_path;
use serde::{Deserialize, Serialize};
use std::path::Path;
use theia_policy::{snapshot, Policy, RoutingError, Rule};

pub mod geodata {
    use serde::{Deserialize, Serialize};
    use theia_policy::RoutingError;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        Io,
        Network,
        Tls,
        Format,
        Integrity,
        Limit,
        Conflict,
        Routing(RoutingError),
    }
    impl From<RoutingError> for Error {
        fn from(value: RoutingError) -> Self {
            Self::Routing(value)
        }
    }
    impl std::fmt::Display for Error {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "geodata: {self:?}")
        }
    }
    impl std::error::Error for Error {}

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Manifest {
        pub release: String,
        pub geosite_sha256: [u8; 32],
        pub geoip_sha256: [u8; 32],
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geodata_directory: Option<String>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(
        default = "snapshot::default_diagnostic_domains",
        skip_serializing_if = "snapshot::is_default_diagnostic_domains"
    )]
    pub diagnostic_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datasets: Option<geodata::Manifest>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Routing(RoutingError),
    Data(geodata::Error),
    Snapshot(snapshot::SnapshotError),
}
impl From<RoutingError> for Error {
    fn from(error: RoutingError) -> Self {
        Self::Routing(error)
    }
}
impl From<geodata::Error> for Error {
    fn from(error: geodata::Error) -> Self {
        Self::Data(error)
    }
}
impl From<snapshot::SnapshotError> for Error {
    fn from(error: snapshot::SnapshotError) -> Self {
        Self::Snapshot(error)
    }
}

impl Settings {
    pub fn transition(before: Option<&Self>, after: Option<&Self>) -> Result<(), Error> {
        match (before, after) {
            (Some(old), Some(new)) => old.accepts_replacement(new),
            (None, Some(new)) => new.validate(),
            (Some(_), None) => Err(Error::Invalid),
            (None, None) => Ok(()),
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        // Revision 1 is the implicit empty baseline. An explicitly emptied
        // policy must retain its revision, not reset to that baseline.
        if self.revision < 2 || !snapshot::validate_diagnostic_domains(&self.diagnostic_domains) {
            return Err(Error::Invalid);
        }
        let requires_data = Policy::requires_geodata(&self.rules)?;
        match (&self.geodata_directory, &self.datasets) {
            (Some(directory), Some(manifest))
                if explicit_file_path(Path::new(directory))
                    && !directory.chars().any(char::is_control)
                    && manifest.release.len() == 14
                    && manifest.release.bytes().all(|b| b.is_ascii_digit())
                    && manifest.geosite_sha256 != [0; 32]
                    && manifest.geoip_sha256 != [0; 32] =>
            {
                Ok(())
            }
            (None, None) if !requires_data => Ok(()),
            _ => Err(Error::Invalid),
        }
    }

    /// A validated replacement must be prepared before publication. No
    /// lower revision or same-revision different settings can be activated.
    pub fn accepts_replacement(&self, next: &Self) -> Result<(), Error> {
        next.validate()?;
        if self == next || next.revision > self.revision {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use theia_policy::Action;

    fn settings() -> Settings {
        Settings {
            revision: 2,
            geodata_directory: None,
            diagnostic_domains: snapshot::default_diagnostic_domains(),
            datasets: None,
            rules: vec![Rule {
                name: "example".into(),
                action: Action::Direct,
                domains: vec!["example.org".into()],
                ips: vec![],
                applications: vec![],
            }],
        }
    }

    #[test]
    fn settings_roundtrip_and_revision_transition_are_strict() {
        let old = settings();
        assert_eq!(
            toml::from_str::<Settings>(&toml::to_string(&old).unwrap()).unwrap(),
            old
        );
        assert!(Settings::transition(Some(&old), None).is_err());
        assert!(Settings::transition(Some(&old), Some(&old)).is_ok());
        let mut next = old.clone();
        next.rules.clear();
        assert!(old.accepts_replacement(&next).is_err());
        next.revision += 1;
        assert!(old.accepts_replacement(&next).is_ok());
        next.revision = 1;
        assert!(next.validate().is_err());
    }

    #[test]
    fn missing_data_or_invalid_selectors_rejected() {
        let mut value = settings();
        value.rules[0].domains = vec!["geosite:google".into()];
        assert!(value.validate().is_err());
        value.rules[0].domains = vec!["bad..domain".into()];
        assert!(value.validate().is_err());
        value.rules[0].domains.clear();
        assert!(value.validate().is_err());
    }
}
