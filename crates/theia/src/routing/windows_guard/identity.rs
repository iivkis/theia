//! Installed machine-owner identity, not user-facing product terminology.
//! One current DEV namespace; installer and native fixtures use the same names.
//! Shared installation paths and registry identities remain in windows_paths
//! so the isolated server can reject access to protected machine state.
//! Wire markers and cryptographic domains are separate protocol contracts.

pub(super) const INSTALLED_CLIENT_EXE: &str = "theia-client.exe";
pub(super) const PREVIOUS_CLIENT_EXE: &str = "previous-theia-client.exe";
pub(super) const SERVICE_NAME: &str = "TheiaAntiDpiOwner";
// Windows derives the service SID from SHA-1 of uppercase UTF-16LE SCM name.
pub(super) const SERVICE_SID: &str = "S-1-5-80-1096888707-639464780-3898127199-824575990-260445926";
pub(super) const PERSISTENT_GUARD_IDENTITY: &str = "Theia Anti-DPI persistent machine guard v1";
pub(super) const MACHINE_OWNER_MUTEX: &str = r"Global\Theia-Anti-DPI-Machine-Owner-V1";
pub(super) const MACHINE_CONTROL_PIPE: &str = r"\\.\pipe\theia-anti-dpi-machine-v1";
pub(super) const MACHINE_DIAGNOSTIC_PIPE: &str = r"\\.\pipe\theia-anti-dpi-machine-diagnostic-v1";
pub(super) const UI_BROKER_PIPE_PREFIX: &str = r"\\.\pipe\theia-anti-dpi-ui-";
pub(super) const SETUP_PENDING_MARKER: &[u8] = b"theia-anti-dpi-setup-v1";

#[cfg(test)]
mod tests {
    use super::*;
    use ring::digest::{digest, SHA1_FOR_LEGACY_USE_ONLY};

    #[test]
    fn installed_names_match_current_namespace() {
        assert_eq!(INSTALLED_CLIENT_EXE, "theia-client.exe");
        assert_eq!(PREVIOUS_CLIENT_EXE, "previous-theia-client.exe");
        assert_eq!(SERVICE_NAME, "TheiaAntiDpiOwner");
        assert_eq!(
            SERVICE_SID,
            "S-1-5-80-1096888707-639464780-3898127199-824575990-260445926"
        );
        assert_eq!(
            PERSISTENT_GUARD_IDENTITY,
            "Theia Anti-DPI persistent machine guard v1"
        );
        assert_eq!(
            MACHINE_OWNER_MUTEX,
            r"Global\Theia-Anti-DPI-Machine-Owner-V1"
        );
        assert_eq!(MACHINE_CONTROL_PIPE, r"\\.\pipe\theia-anti-dpi-machine-v1");
        assert_eq!(
            MACHINE_DIAGNOSTIC_PIPE,
            r"\\.\pipe\theia-anti-dpi-machine-diagnostic-v1"
        );
        assert_eq!(UI_BROKER_PIPE_PREFIX, r"\\.\pipe\theia-anti-dpi-ui-");
        assert_eq!(SETUP_PENDING_MARKER, b"theia-anti-dpi-setup-v1");
    }

    #[test]
    fn registered_service_name_matches_wfp_sid() {
        // SHA-1 here is a Windows SID naming algorithm, not a trust or
        // signature algorithm. Production continues to pin the exact SID.
        let name: Vec<u8> = SERVICE_NAME
            .to_ascii_uppercase()
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, &name);
        let mut sid = String::from("S-1-5-80");
        let (parts, remainder) = hash.as_ref().as_chunks::<4>();
        assert!(remainder.is_empty());
        for part in parts {
            use std::fmt::Write as _;
            write!(sid, "-{}", u32::from_le_bytes(*part)).unwrap();
        }
        assert_eq!(sid, SERVICE_SID);
    }
}
