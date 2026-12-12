//! Cooperating cross-mode ownership. Proxy sessions share a read handle;
//! machine capture requires exclusive sharing on the same kernel file.
//! A crash closes handles automatically. There is no semaphore token leak.
use std::{io, os::windows::ffi::OsStrExt, ptr};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, LocalFree, ERROR_FILE_NOT_FOUND, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
    },
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, GetFileType, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_TYPE_DISK, OPEN_ALWAYS,
    },
    System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE,
        KEY_WOW64_64KEY,
    },
    UI::Shell::FOLDERID_ProgramData,
};

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub(crate) use crate::windows_paths::known_folder;
use crate::windows_paths::{INGRESS_LOCK_FILE, RECOVERY_RECORD_NAME, RECOVERY_REGISTRY_KEY};

pub(crate) fn recovery_pending() -> io::Result<bool> {
    // Read only the presence of the protected record, never the contents.
    // Unknown access/query results are not absence.
    let mut key = ptr::null_mut();
    let result = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(RECOVERY_REGISTRY_KEY).as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut key,
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let mut length = 0;
    let result = unsafe {
        RegQueryValueExW(
            key,
            wide(RECOVERY_RECORD_NAME).as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut length,
        )
    };
    unsafe {
        RegCloseKey(key);
    }
    match result {
        0 => Ok(true),
        ERROR_FILE_NOT_FOUND => Ok(false),
        error => Err(io::Error::from_raw_os_error(error as i32)),
    }
}

pub(crate) struct ModeLease(HANDLE);
impl Drop for ModeLease {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

impl ModeLease {
    fn open(machine: bool) -> io::Result<Self> {
        // ProgramData is the OS-known machine folder, not a user-provided
        // configuration path. The file is never removed or written.
        let path = known_folder(&FOLDERID_ProgramData)?.join(INGRESS_LOCK_FILE);
        Self::open_path(&path, machine)
    }

    fn open_path(path: &std::path::Path, machine: bool) -> io::Result<Self> {
        let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut sd = ptr::null_mut();
        let sddl = wide("D:P(A;;GR;;;AU)(A;;GA;;;SY)(A;;GA;;;BA)");
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut sd,
                ptr::null_mut(),
            )
        } == 0
            || sd.is_null()
        {
            return Err(denied());
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let raw = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ,
                if machine { 0 } else { FILE_SHARE_READ },
                &attrs,
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        let error = io::Error::last_os_error();
        unsafe {
            LocalFree(sd);
        }
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return Err(error);
        }
        let lease = Self(raw);
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileType(raw) } != FILE_TYPE_DISK
            || unsafe { GetFileInformationByHandle(raw, &mut info) } == 0
            || info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
                != 0
            || info.nNumberOfLinks != 1
            || info.nFileSizeHigh != 0
            || info.nFileSizeLow != 0
        {
            return Err(denied());
        }
        // The live handle denies delete/rename/replacement. A hostile
        // creator can deny availability, never turn an exclusive open
        // into a shared lease. No data or security decision is stored here.
        Ok(lease)
    }

    pub(crate) fn proxy() -> io::Result<Self> {
        let lease = Self::open(false)?;
        if recovery_pending()? {
            return Err(denied());
        }
        Ok(lease)
    }

    pub(crate) fn machine() -> io::Result<Self> {
        Self::open(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_mode_sharing_excludes_machine_until_last_proxy_and_reverse() {
        use ring::rand::{SecureRandom, SystemRandom};
        let mut nonce = [0u8; 16];
        SystemRandom::new().fill(&mut nonce).unwrap();
        let directory =
            std::env::temp_dir().join(format!("theia-mode-{:032x}", u128::from_le_bytes(nonce)));
        std::fs::create_dir(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let path = directory.join("ingress.lock");
        // Pre-create only the isolated test file with the ordinary user ACL.
        // Production still uses the fixed ProgramData path and its ACL.
        std::fs::File::create(&path).unwrap();
        let first = ModeLease::open_path(&path, false).unwrap();
        let second = ModeLease::open_path(&path, false).unwrap();
        let sharing_violation = windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION as i32;
        let blocked = |machine| {
            assert_eq!(
                ModeLease::open_path(&path, machine)
                    .err()
                    .unwrap()
                    .raw_os_error(),
                Some(sharing_violation)
            );
        };
        blocked(true);
        drop(first);
        blocked(true);
        drop(second);
        let machine = ModeLease::open_path(&path, true).unwrap();
        blocked(false);
        blocked(true);
        drop(machine);
        drop(ModeLease::open_path(&path, false).unwrap());
    }

    #[test]
    fn known_folder_is_absolute_and_not_a_config_path() {
        let path = known_folder(&FOLDERID_ProgramData).unwrap();
        assert!(path.is_absolute() && path.is_dir());
    }
}
