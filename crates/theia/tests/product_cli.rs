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
    for verb in [
        "tun-setup",
        "tun-setup-repair",
        "tun-setup-open",
        "tun-setup-scm-security",
        "tun-ui-session",
        "tun-owner-service",
    ] {
        let result = Command::new(server)
            .args(["anti-dpi", verb])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2), "{verb}");
        assert!(result.stdout.is_empty(), "{verb}");
    }
}

#[test]
fn renaming_a_product_does_not_change_its_role() {
    let source = env!("CARGO_BIN_EXE_theia-server");
    let dir = std::env::temp_dir().join(format!("theia-role-pin-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(dir.clone());
    let image = dir.join(if cfg!(windows) {
        "theia-client.exe"
    } else {
        "theia-client"
    });
    std::fs::copy(source, &image).unwrap();
    let version = Command::new(&image).arg("--version").output().unwrap();
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).starts_with("theia-server "));
    let rejected = Command::new(&image)
        .args(["anti-dpi", "tun-owner-service"])
        .output()
        .unwrap();
    assert_eq!(rejected.status.code(), Some(2));
}
