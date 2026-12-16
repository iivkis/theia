//! Product-owned loading of verified dataset bytes and routing preparation.
use super::{geodata, snapshot};
use std::path::PathBuf;
use theia_config::routing::Error;
pub use theia_config::routing::Settings;

pub(crate) fn prepare(
    settings: &Settings,
    inbound_scope: &str,
) -> Result<(snapshot::Snapshot, Vec<u8>), Error> {
    settings.validate()?;
    match (&settings.geodata_directory, &settings.datasets) {
        (Some(directory), Some(manifest)) => {
            let pair = geodata::Store::new(PathBuf::from(directory))?
                .load_pinned(manifest, &settings.rules)?;
            Ok(snapshot::Snapshot::build(
                inbound_scope,
                settings.revision,
                &settings.rules,
                pair.geosite(),
                pair.geoip(),
            )?)
        }
        (None, None) => Ok(snapshot::Snapshot::build(
            inbound_scope,
            settings.revision,
            &settings.rules,
            &[],
            &[],
        )?),
        _ => Err(Error::Invalid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routing::{Action, Rule};
    fn settings() -> Settings {
        Settings {
            revision: 2,
            geodata_directory: None,
            diagnostic_domains: crate::routing::snapshot::default_diagnostic_domains(),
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
    fn typed_settings_and_empty_revision() {
        let original = settings();
        let text = toml::to_string(&original).unwrap();
        let decoded: Settings = toml::from_str(&text).unwrap();
        assert_eq!(decoded, original);
        let (snapshot, _) = prepare(&original, "inbound").unwrap();
        assert_eq!(snapshot.manifest().revision, 2);
        let mut next = original.clone();
        next.rules.clear();
        assert!(original.accepts_replacement(&next).is_err());
        next.revision += 1;
        assert!(original.accepts_replacement(&next).is_ok());
        next.revision = 1;
        assert!(next.validate().is_err());
    }
}
