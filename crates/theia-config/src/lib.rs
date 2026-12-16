//! Independent client, server and shared TOML v1 schemas.
//! Validation performs no filesystem, network or OS proxy operations.
#![forbid(unsafe_code)]

pub mod client;
pub mod common;
pub mod routing;
pub mod server;

pub use client::{
    ClientDocument, ClientSettings, Profile, RealityClientBinding, Transport, XhttpMode,
};
pub use common::{
    ensure, explicit_file_path, parse_anchor, valid_dns, valid_id, valid_prefix, valid_remote,
    valid_secret_ref, validate_proxy, validate_shared, Check, ConfigError, IngressMode, LocalProxy,
    Management, SecurityMode, Ui, ANCHOR_PREFIX, MAX_BYTES,
};
pub use server::{Inbound, RealityBinding, ServerDocument, ServerPolicy, ServerSettings, User};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Config {
    Server(ServerDocument),
    Client(ClientDocument),
}

/// Parse a complete UTF-8 document. A generic parser error is intentional:
/// TOML error excerpts may include bearer tokens or other secret values.
pub fn parse(source: &str) -> Result<Config, ConfigError> {
    ensure(
        source.len() <= MAX_BYTES,
        "document",
        "configuration exceeds 1 MiB",
    )?;
    let table: toml::Table = toml::from_str(source)
        .map_err(|_| ConfigError::new("document", "invalid TOML syntax or duplicate key"))?;
    let has_server = table.contains_key("server");
    let has_client = table.contains_key("client");
    ensure(
        has_server ^ has_client,
        "document",
        "exactly one of server or client is required",
    )?;
    // Report only the safe structural field name, never the raw TOML
    // value. Both roles use the same enum and reject retired aliases.
    let (role, records) = if has_server {
        ("server", "inbounds")
    } else {
        ("client", "profiles")
    };
    if let Some(entries) = table
        .get(role)
        .and_then(|section| section.get(records))
        .and_then(toml::Value::as_array)
    {
        for (index, record) in entries.iter().enumerate() {
            if let Some(mode) = record.get("security_mode") {
                ensure(
                    mode.as_str()
                        .and_then(SecurityMode::from_product_name)
                        .is_some(),
                    format!("{role}.{records}[{index}].security_mode"),
                    "only own-tls and smart-reality are supported",
                )?;
            }
        }
    }
    let config = if has_server {
        Config::Server(toml::from_str(source).map_err(|_| {
            ConfigError::new(
                "document",
                "invalid server schema, unknown field or field type",
            )
        })?)
    } else {
        Config::Client(toml::from_str(source).map_err(|_| {
            ConfigError::new(
                "document",
                "invalid client schema, unknown field or field type",
            )
        })?)
    };
    config.validate()?;
    Ok(config)
}

impl Config {
    pub fn validate(&self) -> Check {
        match self {
            Self::Server(doc) => doc.validate(),
            Self::Client(doc) => doc.validate(),
        }
    }
    pub fn to_toml(&self) -> Result<String, ConfigError> {
        self.validate()?;
        let result = match self {
            Self::Server(doc) => toml::to_string_pretty(doc),
            Self::Client(doc) => toml::to_string_pretty(doc),
        }
        .map_err(|_| ConfigError::new("document", "cannot serialize configuration"))?;
        // Double validation guards against accidental changes in serialization semantics.
        parse(&result)?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> String {
        include_str!("../../../examples/server.toml")
            .replace("REPLACE_WITH_64_LOWERCASE_HEX", &"a".repeat(64))
    }
    fn client() -> String {
        include_str!("../../../examples/client.toml").to_owned()
    }
    #[test]
    fn server_and_client_parse_and_round_trip() {
        for source in [server(), client()] {
            let parsed = parse(&source).expect("valid template after digest replacement");
            let serialized = parsed.to_toml().unwrap();
            assert_eq!(parse(&serialized).unwrap(), parsed);
        }
    }
    #[test]
    fn canonical_product_security_names_and_retired_aliases() {
        for source in [server(), client()] {
            let parsed = parse(&source).unwrap();
            let canonical = parsed.to_toml().unwrap();
            assert!(canonical.contains("security_mode = \"own-tls\""));
            assert_eq!(parse(&canonical).unwrap(), parsed);
            for retired in ["plain", "default", "pinned-cert-v1", "browser-h2-btls-v1"] {
                let invalid = canonical.replace(
                    "security_mode = \"own-tls\"",
                    &format!("security_mode = \"{retired}\""),
                );
                assert_ne!(invalid, canonical);
                assert!(parse(&invalid).is_err());
            }
            let old_field =
                canonical.replace("security_mode = \"own-tls\"", "tls_profile = \"default\"");
            assert!(parse(&old_field).is_err());
        }
    }

    #[test]
    fn own_tls_requires_explicit_valid_prefix() {
        for source in [server(), client()] {
            for bad in ["", "/v1/", "/v1/a/b", "/v1/../x", "/v1/a?b", "/v1/a%2fb"] {
                let invalid = source.replace("/v1/theia-example", bad);
                assert!(parse(&invalid).unwrap_err().field.contains("path_prefix"));
            }
            let missing = source
                .lines()
                .filter(|line| !line.starts_with("path_prefix = "))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(parse(&missing).unwrap_err().field.contains("path_prefix"));
        }
    }

    #[test]
    fn server_denies_invalid_ids_digests_and_grants() {
        let original = server();
        for (from, to, expected) in [
            (
                "allowed_user_ids = [\"device-a\"]",
                "allowed_user_ids = []",
                "allowed_user_ids",
            ),
            (
                "allowed_user_ids = [\"device-a\"]",
                "allowed_user_ids = [\"missing\"]",
                "allowed_user_ids",
            ),
            (
                "allowed_user_ids = [\"device-a\"]",
                "allowed_user_ids = [\"device-a\", \"device-a\"]",
                "allowed_user_ids",
            ),
            ("id = \"public\"", "id = \"bad id\"", "id"),
            (
                "token_sha256 = \"",
                "token_sha256 = \"UPPER",
                "token_sha256",
            ),
            (
                "max_connections_total = 1024",
                "max_connections_total = 0",
                "max_connections_total",
            ),
        ] {
            let changed = original.replacen(from, to, 1);
            assert!(
                parse(&changed).unwrap_err().field.contains(expected),
                "{expected}"
            );
        }
    }
    #[test]
    fn own_tls_xhttp_mode_defaults_to_auto_and_is_strict() {
        let original = client();
        let Config::Client(defaults) = parse(&original).unwrap() else {
            panic!("client");
        };
        assert_eq!(
            defaults.client.profiles[0].effective_xhttp_mode(),
            XhttpMode::Auto
        );
        for (raw, mode) in [
            ("auto", XhttpMode::Auto),
            ("stream-one", XhttpMode::StreamOne),
            ("stream-up", XhttpMode::StreamUp),
        ] {
            let explicit = original.replacen(
                "security_mode = \"own-tls\"",
                &format!("security_mode = \"own-tls\"\nxhttp_mode = \"{raw}\""),
                1,
            );
            let accepted = parse(&explicit).unwrap();
            let Config::Client(doc) = &accepted else {
                panic!("client");
            };
            assert_eq!(doc.client.profiles[0].xhttp_mode, Some(mode));
            assert_eq!(parse(&accepted.to_toml().unwrap()).unwrap(), accepted);
            let pinned = explicit.replace(
                "security_mode = \"own-tls\"",
                &format!("security_mode = \"pinned-cert-v1:{}\"", "42".repeat(32)),
            );
            assert!(parse(&pinned).unwrap_err().field.contains("security_mode"));
        }
        let invalid = original.replacen(
            "security_mode = \"own-tls\"",
            "security_mode = \"own-tls\"\nxhttp_mode = \"guess\"",
            1,
        );
        assert!(parse(&invalid).is_err());
    }

    #[test]
    fn local_stun_requires_separate_explicit_consent() {
        let original = client();
        let Config::Client(default) = parse(&original).unwrap() else {
            panic!("client");
        };
        assert_ne!(default.client.profiles[0].direct_dpi_stun, Some(true));
        let stun_only = original.replacen(
            "quic_negative_cache_ttl_s = 900",
            "quic_negative_cache_ttl_s = 900\ndirect_dpi_stun = true",
            1,
        );
        assert_eq!(
            parse(&stun_only).unwrap_err().field,
            "client.profiles[0].direct_dpi_stun"
        );
        let consent = original.replacen(
            "quic_negative_cache_ttl_s = 900",
            "quic_negative_cache_ttl_s = 900\ndirect_dpi = true\ndirect_dpi_stun = true",
            1,
        );
        let accepted = parse(&consent).unwrap();
        let Config::Client(doc) = &accepted else {
            panic!("client");
        };
        assert_eq!(doc.client.profiles[0].direct_dpi_stun, Some(true));
        assert_eq!(parse(&accepted.to_toml().unwrap()).unwrap(), accepted);
    }

    #[test]
    fn ingress_defaults_and_legacy_proxy_keys_are_rejected() {
        let original = client();
        let omitted = original.replace("ingress_mode = \"system_proxy\"\n", "");
        let Config::Client(doc) = parse(&omitted).unwrap() else {
            panic!("client")
        };
        assert_eq!(doc.client.ingress_mode, IngressMode::SystemProxy);
        for mode in ["tun", "packet", "off", "manual", "system-proxy"] {
            let input = original.replace(
                "ingress_mode = \"system_proxy\"",
                &format!("ingress_mode = \"{mode}\""),
            );
            assert!(parse(&input).is_err(), "{mode}");
        }
        for key in [
            "system_proxy = \"off\"",
            "system_proxy = \"manual\"",
            "direct_dpi = true",
            "direct_dpi_stun = true",
        ] {
            let input = original.replace("[client.proxy]", &format!("[client.proxy]\n{key}"));
            assert!(parse(&input).is_err(), "{key}");
        }
    }

    #[test]
    fn rejects_unsafe_client_settings() {
        let original = client();
        for (from, to, expected) in [
            (
                "ingress_mode = \"system_proxy\"",
                "ingress_mode = \"tun\"",
                "client.ingress_mode",
            ),
            (
                "http_listen = \"127.0.0.1:7890\"",
                "http_listen = \"0.0.0.0:7890\"",
                "http_listen",
            ),
            (
                "socks5_listen = \"127.0.0.1:7891\"",
                "socks5_listen = \"127.0.0.1:7890\"",
                "client.proxy",
            ),
            (
                "security_mode = \"own-tls\"",
                "security_mode = \"chrome133\"",
                "security_mode",
            ),
            (
                "auth_token = \"env:THEIA_AUTH_TOKEN\"",
                "auth_token = \"literal-secret\"",
                "auth_token",
            ),
            (
                "quic_connect_timeout_ms = 1600",
                "quic_connect_timeout_ms = 499",
                "quic_connect_timeout_ms",
            ),
            (
                "active_profile = \"home\"",
                "active_profile = \"missing\"",
                "active_profile",
            ),
        ] {
            let changed = original.replacen(from, to, 1);
            assert!(
                parse(&changed).unwrap_err().field.contains(expected),
                "{expected}"
            );
        }
    }
    #[test]
    fn retired_security_modes_are_rejected_even_with_experimental_backend() {
        let source = client();
        for mode in [
            "browser-h2-btls-v1".into(),
            format!("pinned-cert-v1:{}", "42".repeat(32)),
            format!("pinned-cert-stream-up-v1:{}", "42".repeat(32)),
        ] {
            for transport in ["h2", "h3", "auto"] {
                let bad = source
                    .replace(
                        "security_mode = \"own-tls\"",
                        &format!("security_mode = \"{mode}\""),
                    )
                    .replace(
                        "transport = \"auto\"",
                        &format!("transport = \"{transport}\""),
                    );
                assert!(parse(&bad).is_err());
            }
        }
        for mode in ["pinned-cert-v1", "pinned-cert-stream-up-v1"] {
            let bad = server().replace(
                "security_mode = \"own-tls\"",
                &format!("security_mode = \"{mode}\""),
            );
            assert!(parse(&bad).is_err());
        }
    }

    #[test]
    fn unknown_keys_versions_and_malformed_input_fail() {
        for src in [
            client().replace("schema_version = 1", "schema_version = 2"),
            client().replace(
                "ingress_mode = \"system_proxy\"",
                "ingress_mode = \"system_proxy\"\nunsafe = true",
            ),
            client().replace(
                "schema_version = 1",
                "schema_version = 1\nschema_version = 1",
            ),
            client().replace("schema_version = 1", "schema_version = \"secret\""),
        ] {
            assert!(parse(&src).is_err());
        }
        assert!(parse(&"x".repeat(MAX_BYTES + 1)).is_err());
    }
    #[test]
    fn wildcards_and_dual_stack_listener_collisions_are_rejected() {
        let original = server();
        let secondary = r#"
[[server.inbounds]]
id = "other"
path_prefix = "/v1/other"
allowed_user_ids = ["device-a"]
quic_listen = "127.0.0.1:443"
h2_listen = "[::]:443"
server_name = "edge.example.org"
tls_cert = "file:/etc/theia/tls/fullchain.pem"
tls_key = "file:/etc/theia/tls/privkey.pem"
"#;
        let source = original.replace(
            "[[server.users]]",
            &format!("{secondary}\n[[server.users]]"),
        );
        assert!(parse(&source).unwrap_err().field.contains("quic_listen"));
        let without_udp_conflict = source.replace(
            "quic_listen = \"127.0.0.1:443\"",
            "quic_listen = \"127.0.0.1:444\"",
        );
        assert!(parse(&without_udp_conflict)
            .unwrap_err()
            .field
            .contains("h2_listen"));
    }
}
