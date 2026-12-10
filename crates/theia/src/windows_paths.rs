//! Shared Windows path identity, without Proxy, TUN, WFP or SCM ownership.
use std::{io, os::windows::ffi::OsStringExt, path::PathBuf, ptr};
use windows_sys::{
    core::GUID,
    Win32::{
        Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT, System::Com::CoTaskMemFree,
        UI::Shell::SHGetKnownFolderPath,
    },
};

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

pub(crate) fn known_folder(id: &GUID) -> io::Result<PathBuf> {
    let mut raw = ptr::null_mut();
    let result = unsafe { SHGetKnownFolderPath(id, 0, ptr::null_mut(), &mut raw) };
    if result != 0 || raw.is_null() {
        if !raw.is_null() {
            unsafe {
                CoTaskMemFree(raw.cast());
            }
        }
        return Err(denied());
    }
    let path = (|| {
        let mut length = 0;
        while length < 32768 && unsafe { *raw.add(length) } != 0 {
            length += 1;
        }
        if length == 0 || length == 32768 {
            return Err(denied());
        }
        let path = PathBuf::from(std::ffi::OsString::from_wide(unsafe {
            std::slice::from_raw_parts(raw, length)
        }));
        if !path.is_absolute() {
            return Err(denied());
        }
        use std::os::windows::fs::MetadataExt;
        for entry in path.ancestors() {
            if entry.as_os_str().is_empty() {
                break;
            }
            if std::fs::symlink_metadata(entry)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT
                != 0
            {
                return Err(denied());
            }
        }
        Ok(path)
    })();
    unsafe {
        CoTaskMemFree(raw.cast());
    }
    path
}

// Installed Windows identities are compatibility/security contracts, not
// product terminology. Preserve them until an explicit fail-closed cutover
// can prove the old SCM/WFP/registry/lock ownership is absent or recovered.
#[cfg(target_arch = "x86_64")]
pub(crate) const MACHINE_DIR: &str = "TheiaF20";
#[cfg(target_arch = "x86_64")]
pub(crate) const MACHINE_LOG_DIR: &str = "TheiaF20Logs";
#[cfg(any(feature = "client-runtime", test))]
pub(crate) const RECOVERY_REGISTRY_KEY: &str = r"SOFTWARE\TheiaF20MachineGuardV1";
#[cfg(any(feature = "client-runtime", test))]
pub(crate) const RECOVERY_RECORD_NAME: &str = "RecoveryV1";
#[cfg(any(feature = "client-runtime", test))]
pub(crate) const INGRESS_LOCK_FILE: &str = "TheiaF20IngressV1.lock";

#[cfg(target_arch = "x86_64")]
pub(crate) fn machine_root() -> io::Result<PathBuf> {
    use windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles;
    Ok(known_folder(&FOLDERID_ProgramFiles)?.join(MACHINE_DIR))
}

/// The foreign server profile must never downgrade access to protected
/// machine state to ordinary user file I/O. Compare canonical parent
/// ancestors with the fixed OS-known installation and bootstrap log roots.
#[cfg(all(target_arch = "x86_64", any(not(feature = "client-runtime"), test)))]
pub(crate) fn reject_machine_path(path: &std::path::Path) -> io::Result<()> {
    use std::path::Path;
    let root = machine_root()?;
    let program_files = std::fs::canonicalize(root.parent().ok_or_else(denied)?)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let actual = std::fs::canonicalize(parent)?;
    if protected_parent(&program_files, &actual) {
        return Err(denied());
    }
    Ok(())
}

#[cfg(all(target_arch = "x86_64", any(not(feature = "client-runtime"), test)))]
fn protected_parent(program_files: &std::path::Path, parent: &std::path::Path) -> bool {
    let root = program_files.join(MACHINE_DIR);
    let logs = program_files.join(MACHINE_LOG_DIR);
    parent.ancestors().any(|ancestor| {
        [root.as_path(), logs.as_path()].iter().any(|expected| {
            ancestor
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&expected.as_os_str().to_string_lossy())
        })
    })
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn protected_machine_scope_is_not_an_ordinary_server_directory() {
        let root = Path::new(r"C:\Program Files");
        for protected in [
            r"C:\Program Files\TheiaF20",
            r"c:\program files\THEIAF20\ledger",
            r"C:\Program Files\TheiaF20\logs\old",
            r"C:\Program Files\TheiaF20Logs",
        ] {
            assert!(protected_parent(root, Path::new(protected)));
        }
        for ordinary in [
            r"C:\Program Files",
            r"C:\Program Files\TheiaF20-other",
            r"C:\TheiaServer",
        ] {
            assert!(!protected_parent(root, Path::new(ordinary)));
        }
    }

    #[test]
    fn ordinary_temporary_directory_passes_the_foreign_path_guard() {
        let path = std::env::temp_dir().join("theia-server-profile.toml");
        assert!(reject_machine_path(&path).is_ok());
    }
}
