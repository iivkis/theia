//! Installed machine-owner identity, not user-facing product terminology.
//! Keep these exact registered names until a coordinated fail-closed cutover.
//! Shared installation paths and registry identities remain in windows_paths
//! so the isolated server can reject access to protected machine state.
//! Wire markers and cryptographic domains are separate protocol contracts.

pub(super) const SERVICE_NAME: &str = "TheiaF20Owner";
// Windows derives the service SID from SHA-1 of uppercase UTF-16LE SCM name.
pub(super) const SERVICE_SID: &str = "S-1-5-80-3826404637-726969392-1347778863-3209679403-1773151783";
pub(super) const PERSISTENT_GUARD_IDENTITY: &str = "Theia F-20 persistent machine guard v1";
pub(super) const MACHINE_OWNER_MUTEX: &str = r"Global\Theia-F20-Machine-Owner-V1";
pub(super) const MACHINE_CONTROL_PIPE: &str = r"\\.\pipe\theia-f20-machine-v1";
pub(super) const MACHINE_DIAGNOSTIC_PIPE: &str = r"\\.\pipe\theia-f20-machine-diagnostic-v2";
pub(super) const UI_BROKER_PIPE_PREFIX: &str = r"\\.\pipe\theia-f20-ui-";
pub(super) const SETUP_PENDING_MARKER: &[u8] = b"theia-f20-setup-v1";

#[cfg(test)]
mod tests {
    use super::*;
    use ring::digest::{digest, SHA1_FOR_LEGACY_USE_ONLY};

    #[test]
    fn installed_names_are_unchanged() {
        assert_eq!(SERVICE_NAME, "TheiaF20Owner");
        assert_eq!(SERVICE_SID, "S-1-5-80-3826404637-726969392-1347778863-3209679403-1773151783");
        assert_eq!(PERSISTENT_GUARD_IDENTITY, "Theia F-20 persistent machine guard v1");
        assert_eq!(MACHINE_OWNER_MUTEX, r"Global\Theia-F20-Machine-Owner-V1");
        assert_eq!(MACHINE_CONTROL_PIPE, r"\\.\pipe\theia-f20-machine-v1");
        assert_eq!(MACHINE_DIAGNOSTIC_PIPE, r"\\.\pipe\theia-f20-machine-diagnostic-v2");
        assert_eq!(UI_BROKER_PIPE_PREFIX, r"\\.\pipe\theia-f20-ui-");
        assert_eq!(SETUP_PENDING_MARKER, b"theia-f20-setup-v1");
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
        for part in hash.as_ref().chunks_exact(4) {
            use std::fmt::Write as _;
            write!(sid, "-{}", u32::from_le_bytes(part.try_into().unwrap())).unwrap();
        }
        assert_eq!(sid, SERVICE_SID);
    }
}
