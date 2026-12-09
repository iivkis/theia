use std::process::Command;

#[test]
fn product_binaries_have_disjoint_cli_and_version() {
    let client = env!("CARGO_BIN_EXE_theia-client");
    let server = env!("CARGO_BIN_EXE_theia-server");
    for (binary, name, foreign) in [
        (client, "theia-client", ["server", "status"]),
        (server, "theia-server", ["anti-dpi", "tun-owner-service"]),
    ] {
        let version = Command::new(binary).arg("--version").output().unwrap();
        assert!(version.status.success());
        assert!(String::from_utf8_lossy(&version.stdout).starts_with(name));
        let rejected = Command::new(binary).args(foreign).output().unwrap();
        assert_eq!(rejected.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&rejected.stderr).contains(name));
    }
}

#[test]
fn server_refuses_all_private_tun_helper_verbs_before_dispatch() {
    let server = env!("CARGO_BIN_EXE_theia-server");
    for verb in ["tun-setup", "tun-setup-repair", "tun-setup-open", "tun-setup-scm-security", "tun-ui-session", "tun-owner-service"] {
        let result = Command::new(server).args(["anti-dpi", verb]).output().unwrap();
        assert_eq!(result.status.code(), Some(2), "{verb}");
        assert!(result.stdout.is_empty(), "{verb}");
    }
}
