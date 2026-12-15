//! Linux-only preparation for the existing disposable cross-host test.
//! This is an authenticated F-14 fixture, not evidence of external
//! reference health or unauthenticated relay interoperability.
#![cfg(all(target_os = "linux", feature = "server-runtime"))]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use std::{fs, net::SocketAddr, path::PathBuf};
use theia::{
    config::{self, Config, User},
    identity_publication::Publication,
    reality_bootstrap, reality_cli,
    reality_config::{self, Request, ServerRequest},
    reference_health::{self, Evidence, Plan, State, Store, Target},
};
use zeroize::Zeroizing;

#[test]
#[ignore = "only the isolated cross-host CI guest may prepare this fixture"]
fn prepare_authenticated_reality_cross_host() {
    use std::os::unix::fs::PermissionsExt;

    assert_eq!(
        std::env::var("THEIA_REALITY_XHOST_RUN").as_deref(),
        Ok("yes")
    );
    let base = PathBuf::from(std::env::var_os("THEIA_REALITY_XHOST_DIRECTORY").unwrap());
    assert!(base.is_absolute());
    assert_eq!(fs::metadata(&base).unwrap().permissions().mode() & 0o077, 0);
    let config_path = base.join("server-runtime.toml");
    let endpoint: SocketAddr = std::env::var("THEIA_REALITY_XHOST_ENDPOINT")
        .unwrap()
        .parse()
        .unwrap();
    assert!(endpoint.is_ipv4() && !endpoint.ip().is_loopback() && !endpoint.ip().is_unspecified());

    // Same test-only metadata model as the existing dual-mode terminal
    // fixture. The guest driver must isolate this non-live reference.
    // No production validation, reference discovery or timer is changed.
    let now = reference_health::unix_now().unwrap();
    let state = State::new(
        Plan {
            schema_version: 1,
            inbound: "cross-reality".into(),
            endpoint: endpoint.to_string(),
            own_ips: vec![endpoint.ip()],
            references: vec![Target {
                server_name: "reference.example.org".into(),
                address: "93.184.216.2:443".parse().unwrap(),
            }],
        },
        vec![Evidence {
            h2_status: Some(200),
            h3_status: Some(200),
        }],
        now,
    )
    .unwrap();
    let health = base.join("health.toml");
    Store::new(&health).unwrap().enroll(&state).unwrap();
    let bundle = base.join("bundle");
    let health_sha256 = state.snapshot_sha256().unwrap();
    let record = theia::reality_provision::create(&state, health_sha256, &bundle, now).unwrap();

    // Generate a new test-only grant on the Linux server. Only a
    // confidential invitation, never the private identity, crosses hosts.
    let mut bearer = Zeroizing::new([0u8; 32]);
    SystemRandom::new().fill(&mut bearer[..]).unwrap();
    let Config::Server(mut doc) = config::read_file(&config_path).unwrap() else {
        panic!("cross-host server config required");
    };
    doc.server.users.push(User {
        id: "cross-reality-user".into(),
        token_sha256: format!("{:x}", Sha256::digest(&bearer[..])),
        disabled: false,
    });
    config::atomic_write(&config_path, &Config::Server(doc)).unwrap();

    let request = Request::Server(ServerRequest {
        health: health.clone(),
        bundle: bundle.clone(),
        health_sha256,
        identity_sha256: record.identity_sha256,
        listen: endpoint,
        grants: vec!["cross-reality-user".into()],
    });
    let before = fs::read(&config_path).unwrap();
    let review = reality_config::prepare(&config_path, &request, now).unwrap();
    assert_eq!(fs::read(&config_path).unwrap(), before);
    reality_config::apply(&config_path, &request, review.approval_sha256(), now).unwrap();

    let publication = Publication::new(&bundle.join("publication.toml")).unwrap();
    let (signed, next) = publication.documents(now).unwrap();
    assert!(next.is_none());
    let descriptor = base.join("descriptor.toml");
    reality_bootstrap::create_text(&descriptor, &signed).unwrap();
    let token = base.join("issue-token");
    reality_bootstrap::create_text(&token, &Zeroizing::new(URL_SAFE_NO_PAD.encode(&bearer[..])))
        .unwrap();
    let output = base.join("cross-reality.theia");
    let path = |p: &std::path::Path| p.to_str().unwrap().to_owned();
    // Use the existing registered issuance command, including its material
    // binding checks. Do not construct the invitation wire in the test.
    let result = reality_cli::run(reality_cli::Command::Issued {
        health: path(&health),
        key: path(&bundle.join("identity.key")),
        descriptor: path(&descriptor),
        server: path(&config_path),
        user: "cross-reality-user".into(),
        token: path(&token),
        admission: path(&bundle.join("admission.key")),
        output: path(&output),
    });
    assert!(result.is_ok(), "registered fixture issuance failed");
    fs::remove_file(token).unwrap();
    let uri = reality_bootstrap::read_text(&output, reality_bootstrap::MAX_URI, true).unwrap();
    let invitation = reality_bootstrap::Invitation::decode(&uri, now).unwrap();
    assert!(invitation.has_token());
    assert_eq!(invitation.fingerprint(), record.identity_sha256);
    let fingerprint: String = record
        .identity_sha256
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    fs::write(base.join("cross-reality.identity"), fingerprint).unwrap();
}
