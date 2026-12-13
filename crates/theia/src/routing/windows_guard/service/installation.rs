//! Verify actual protected SCM configuration and installation handles.
//! No caller-supplied executable, DLL, policy path or ledger location.
use super::super::{exact_admin_acl, identity::INSTALLED_CLIENT_EXE, Security};
use super::{denied, digest, hex};
use crate::anti_dpi::{authority::Candidate, Document};
use serde::Deserialize;
use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::Win32::{
    Foundation::GENERIC_READ,
    Security::{
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        GetSecurityDescriptorDacl, GetSecurityDescriptorGroup, GetSecurityDescriptorOwner, ACL,
        DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSID,
    },
    Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ALL_ACCESS,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_READ, READ_CONTROL,
    },
    System::{Services::*, Threading::GetCurrentProcessId},
};

pub(super) use super::super::identity::{SERVICE_NAME, SETUP_PENDING_MARKER};
pub(super) const SETUP_STAGE_OWNER: &str = "stage-owner";
pub(super) const UPDATE_PENDING: &str = "update-pending";
pub(super) const UPDATE_NEW: &str = "update-new.exe";
pub(super) const UPDATE_BACKUP: &str = "update-previous.exe";
pub(super) const RETIRED: &str = "uninstall-state";
pub(super) const RETIRED_IMAGE: &str = "retained-client.exe";
pub(super) const RETIRED_DLL: &str = "retained-wintun.dll";
const SECURITY_INFO: u32 =
    OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;

// QueryServiceConfigW and QueryServiceObjectSecurity accept at most 8 KiB,
// not 8192 machine words. Keep native alignment without exceeding the RPC
// byte limit (including on x64).
const SCM_QUERY_MAX_BYTES: usize = 8 * 1024;
type ScmQueryBuffer = [usize; SCM_QUERY_MAX_BYTES / std::mem::size_of::<usize>()];

fn scm_query_buffer() -> ScmQueryBuffer {
    [0; SCM_QUERY_MAX_BYTES / std::mem::size_of::<usize>()]
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
pub(super) fn root() -> io::Result<PathBuf> {
    crate::windows_paths::machine_root()
}

/// Read-only setup inventory. This is not a permission grant or readiness
/// check: the protected service still independently pins every component.
pub(super) fn layout_at(root: &Path) -> Result<(), super::SetupIssue> {
    layout(root, false, false)
}
pub(super) fn layout_for_setup(root: &Path) -> Result<(), super::SetupIssue> {
    layout(root, true, false)
}
pub(super) fn layout_for_update(root: &Path) -> Result<(), super::SetupIssue> {
    layout(root, false, true)
}
fn layout(root: &Path, pending: bool, update: bool) -> Result<(), super::SetupIssue> {
    use super::SetupIssue;
    fn entry(path: &Path, directory: bool, missing: SetupIssue) -> Result<(), SetupIssue> {
        let meta = std::fs::symlink_metadata(path).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => missing,
            io::ErrorKind::PermissionDenied => SetupIssue::Administrator,
            _ => SetupIssue::InvalidInstallation,
        })?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (directory && !meta.is_dir())
            || (!directory && !meta.is_file())
        {
            return Err(SetupIssue::InvalidInstallation);
        }
        Ok(())
    }
    entry(root, true, SetupIssue::MissingInstallation)?;
    let marker = root.join("setup-pending");
    if pending {
        entry(&marker, false, SetupIssue::IncompleteInstallation)?;
    } else {
        for marker in [&marker, &root.join(SETUP_STAGE_OWNER)] {
            match std::fs::symlink_metadata(marker) {
                Ok(_) => return Err(SetupIssue::IncompleteInstallation),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(SetupIssue::from_layout_error(error)),
            }
        }
    }
    for name in [RETIRED, RETIRED_IMAGE, RETIRED_DLL] {
        match std::fs::symlink_metadata(root.join(name)) {
            Ok(_) => return Err(SetupIssue::RetirementPending),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(SetupIssue::from_layout_error(error)),
        }
    }
    if update {
        entry(
            &root.join(UPDATE_PENDING),
            false,
            SetupIssue::MaintenancePending,
        )?;
    } else {
        for name in [UPDATE_PENDING, UPDATE_NEW, UPDATE_BACKUP] {
            match std::fs::symlink_metadata(root.join(name)) {
                Ok(_) => return Err(SetupIssue::MaintenancePending),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(SetupIssue::from_layout_error(error)),
            }
        }
    }
    let missing = if pending {
        SetupIssue::IncompleteInstallation
    } else {
        SetupIssue::InvalidInstallation
    };
    for name in [
        INSTALLED_CLIENT_EXE,
        "wintun.dll",
        "install.toml",
        "anti-dpi.toml",
    ] {
        entry(&root.join(name), false, missing)?;
    }
    entry(&root.join("ledger"), true, missing)
}

pub(super) fn setup_policy(path: &Path) -> io::Result<()> {
    use super::SetupIssue;
    let root = root()?;
    layout_at(&root).map_err(SetupIssue::error)?;
    let expected = std::fs::canonicalize(root.join("anti-dpi.toml"))
        .map_err(|error| SetupIssue::from_layout_error(error).error())?;
    let actual = std::fs::canonicalize(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            SetupIssue::WrongPolicy.error()
        } else {
            SetupIssue::from_layout_error(error).error()
        }
    })?;
    if actual != expected {
        return Err(SetupIssue::WrongPolicy.error());
    }
    Ok(())
}
fn command(image: &Path) -> io::Result<std::ffi::OsString> {
    let path = image.as_os_str();
    if path.encode_wide().any(|c| c == 0 || c == u16::from(b'"')) {
        return Err(denied());
    }
    let mut result = std::ffi::OsString::from("\"");
    result.push(path);
    result.push("\" anti-dpi tun-owner-service");
    Ok(result)
}
pub(super) fn protected(path: &Path, directory: bool) -> io::Result<File> {
    if !crate::bounded_input::explicit_file_path(path) {
        return Err(denied());
    }
    for part in path.ancestors() {
        if part.as_os_str().is_empty() {
            break;
        }
        if std::fs::symlink_metadata(part)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(denied());
        }
    }
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES | if directory { 0 } else { GENERIC_READ })
        .share_mode(FILE_SHARE_READ)
        .custom_flags(
            FILE_FLAG_OPEN_REPARSE_POINT
                | if directory {
                    FILE_FLAG_BACKUP_SEMANTICS
                } else {
                    0
                },
        )
        .open(path)?;
    let meta = file.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (directory && !meta.is_dir())
        || (!directory && !meta.is_file())
    {
        return Err(denied());
    }
    verify_file_acl(&file)?;
    if !directory {
        verify_single_link(&file)?;
    }
    Ok(file)
}

/// Inspect the exact opened regular-file handle, including on writable
/// locks. An otherwise correct ACL does not establish a unique pathname.
pub(super) fn verify_single_link(file: &File) -> io::Result<()> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.nNumberOfLinks != 1 {
        return Err(denied());
    }
    Ok(())
}

/// Check the actual opened handle, not a second pathname lookup.
pub(super) fn verify_file_acl(file: &File) -> io::Result<()> {
    let mut descriptor = Security(ptr::null_mut());
    let (mut owner, mut group): (PSID, PSID) = (ptr::null_mut(), ptr::null_mut());
    let mut acl: *mut ACL = ptr::null_mut();
    let result = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            SECURITY_INFO,
            &mut owner,
            &mut group,
            &mut acl,
            ptr::null_mut(),
            &mut descriptor.0,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    if !exact_admin_acl(descriptor.0, owner, group, acl, FILE_ALL_ACCESS) {
        return Err(denied());
    }
    Ok(())
}

pub(super) struct ServiceHandle(SC_HANDLE);
impl Drop for ServiceHandle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}
impl ServiceHandle {
    fn open(access: u32) -> io::Result<Self> {
        let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
        if manager.is_null() {
            return Err(io::Error::last_os_error());
        }
        let manager = Self(manager);
        let service = unsafe {
            OpenServiceW(
                manager.0,
                wide(SERVICE_NAME).as_ptr(),
                access | SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | READ_CONTROL,
            )
        };
        if service.is_null() {
            return Err(io::Error::last_os_error());
        }
        let service = Self(service);
        service.verify(&root()?.join(INSTALLED_CLIENT_EXE))?;
        Ok(service)
    }
    pub(super) fn open_for_start() -> io::Result<Self> {
        Self::open(SERVICE_START)
    }
    pub(super) fn open_for_status() -> io::Result<Self> {
        Self::open(0)
    }

    fn verify(&self, image: &Path) -> io::Result<()> {
        self.verify_config(image)?;
        self.verify_security()
    }

    fn verify_config(&self, image: &Path) -> io::Result<()> {
        // Fixed bounded SCM buffers. Pointers returned in QUERY_SERVICE_CONFIG
        // must be inside the allocation and NUL terminated.
        let mut buffer = scm_query_buffer();
        let size = std::mem::size_of_val(buffer.as_slice()) as u32;
        let mut needed = 0;
        let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        if unsafe { QueryServiceConfigW(self.0, config, size, &mut needed) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let config = unsafe { &*config };
        let service_type = config.dwServiceType == SERVICE_WIN32_OWN_PROCESS;
        let start = config.dwStartType == SERVICE_DEMAND_START;
        let image_matches = read_wide(&buffer, config.lpBinaryPathName)? == command(image)?;
        let account = read_wide(&buffer, config.lpServiceStartName)? == "LocalSystem";
        if !(service_type && start && image_matches && account) {
            crate::diag!(
                Warn,
                "tun_owner_installation",
                "scm_config_mismatch",
                "service_type" = crate::diagnostics::Value::Flag(service_type),
                "start" = crate::diagnostics::Value::Flag(start),
                "image" = crate::diagnostics::Value::Flag(image_matches),
                "account" = crate::diagnostics::Value::Flag(account)
            );
            return Err(denied());
        }
        let mut sid = SERVICE_SID_INFO {
            dwServiceSidType: 0,
        };
        if unsafe {
            QueryServiceConfig2W(
                self.0,
                SERVICE_CONFIG_SERVICE_SID_INFO,
                (&mut sid as *mut SERVICE_SID_INFO).cast(),
                std::mem::size_of_val(&sid) as u32,
                &mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if sid.dwServiceSidType != SERVICE_SID_TYPE_UNRESTRICTED {
            crate::diag!(
                Warn,
                "tun_owner_installation",
                "scm_sid_mismatch",
                "sid_type" = crate::diagnostics::Value::Count(u64::from(sid.dwServiceSidType))
            );
            return Err(denied());
        }
        Ok(())
    }

    fn verify_security(&self) -> io::Result<()> {
        let mut needed = 0;
        let mut descriptor = scm_query_buffer();
        let bytes = std::mem::size_of_val(descriptor.as_slice()) as u32;
        let sd = descriptor.as_mut_ptr().cast();
        if unsafe { QueryServiceObjectSecurity(self.0, SECURITY_INFO, sd, bytes, &mut needed) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let (mut owner, mut group): (PSID, PSID) = (ptr::null_mut(), ptr::null_mut());
        let mut acl: *mut ACL = ptr::null_mut();
        let (mut present, mut defaulted) = (0, 0);
        if unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) } == 0
            || unsafe { GetSecurityDescriptorGroup(sd, &mut group, &mut defaulted) } == 0
            || unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if present == 0 || !exact_admin_acl(sd, owner, group, acl, SERVICE_ALL_ACCESS) {
            use windows_sys::Win32::Security::{
                GetSecurityDescriptorControl, IsWellKnownSid, WinBuiltinAdministratorsSid,
                SE_DACL_PROTECTED,
            };
            let mut control = 0;
            let mut revision = 0;
            let has_control =
                unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } != 0;
            crate::diag!(
                Warn,
                "tun_owner_installation",
                "scm_acl_mismatch",
                "owner_admin" = crate::diagnostics::Value::Flag(
                    !owner.is_null()
                        && unsafe { IsWellKnownSid(owner, WinBuiltinAdministratorsSid) } != 0
                ),
                "group_admin" = crate::diagnostics::Value::Flag(
                    !group.is_null()
                        && unsafe { IsWellKnownSid(group, WinBuiltinAdministratorsSid) } != 0
                ),
                "dacl_present" = crate::diagnostics::Value::Flag(present != 0 && !acl.is_null()),
                "protected" = crate::diagnostics::Value::Flag(
                    has_control && control & SE_DACL_PROTECTED != 0
                ),
                "ace_count" = crate::diagnostics::Value::Count(if acl.is_null() {
                    0
                } else {
                    u64::from(unsafe { (*acl).AceCount })
                })
            );
            return Err(denied());
        }
        Ok(())
    }

    /// Setup-only: require the exact protected pending installation and
    /// stopped demand-start owner before changing its security descriptor.
    /// No arbitrary service name, descriptor, executable or policy input.
    pub(super) fn finalize_setup_security() -> io::Result<()> {
        use windows_sys::Win32::Storage::FileSystem::{WRITE_DAC, WRITE_OWNER};

        let root = root()?;
        layout_for_setup(&root).map_err(super::SetupIssue::error)?;
        let _directory = protected(&root, true)?;
        let image = root.join(INSTALLED_CLIENT_EXE);
        let _image = protected(&image, false)?;
        if std::fs::canonicalize(std::env::current_exe()?)? != std::fs::canonicalize(&image)?
            || crate::windows_mode::recovery_pending()?
        {
            return Err(denied());
        }
        let marker = protected(&root.join("setup-pending"), false)?;
        let mut bytes = Vec::new();
        marker.take(65).read_to_end(&mut bytes)?;
        if bytes != SETUP_PENDING_MARKER {
            return Err(denied());
        }
        let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
        if manager.is_null() {
            return Err(io::Error::last_os_error());
        }
        let manager = Self(manager);
        let service = unsafe {
            OpenServiceW(
                manager.0,
                wide(SERVICE_NAME).as_ptr(),
                SERVICE_QUERY_CONFIG
                    | SERVICE_QUERY_STATUS
                    | READ_CONTROL
                    | WRITE_DAC
                    | WRITE_OWNER,
            )
        };
        if service.is_null() {
            return Err(io::Error::last_os_error());
        }
        let service = Self(service);
        service.verify_config(&image)?;
        let status = service.status()?;
        if status.dwCurrentState != SERVICE_STOPPED || status.dwProcessId != 0 {
            return Err(denied());
        }
        let sd = Security::from_sddl("O:BAG:BAD:P(A;;0x000f01ff;;;SY)(A;;0x000f01ff;;;BA)")?;
        // sc.exe sdset only applies DACL information. Explicitly request
        // all three components, then read the actual SCM descriptor back.
        if unsafe { SetServiceObjectSecurity(service.0, SECURITY_INFO, sd.0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        service.verify(&image)
    }

    // Create only the fixed demand-start owner. The retirement marker stays
    // present until exact config, SID, ACL and package readback succeed.
    pub(super) fn restore_registration() -> io::Result<()> {
        use windows_sys::Win32::Storage::FileSystem::{DELETE, WRITE_DAC, WRITE_OWNER};
        if crate::windows_mode::recovery_pending()? {
            return Err(denied());
        }
        let root = root()?;
        let image = root.join(INSTALLED_CLIENT_EXE);
        let _image = protected(&image, false)?;
        let _marker = protected(&root.join(RETIRED), false)?;
        let manager = unsafe {
            OpenSCManagerW(
                ptr::null(),
                ptr::null(),
                SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT,
            )
        };
        if manager.is_null() {
            return Err(io::Error::last_os_error());
        }
        let manager = Self(manager);
        let binary = command(&image)?;
        let binary: Vec<u16> = binary.encode_wide().chain([0]).collect();
        let name = wide(SERVICE_NAME);
        let display = wide("Theia Anti-DPI TUN Owner");
        let service = unsafe {
            CreateServiceW(
                manager.0,
                name.as_ptr(),
                display.as_ptr(),
                SERVICE_QUERY_CONFIG
                    | SERVICE_QUERY_STATUS
                    | SERVICE_CHANGE_CONFIG
                    | READ_CONTROL
                    | WRITE_DAC
                    | WRITE_OWNER
                    | DELETE,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                binary.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            )
        };
        if service.is_null() {
            return Err(io::Error::last_os_error());
        }
        let service = Self(service);
        let result = (|| {
            let sid = SERVICE_SID_INFO {
                dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED,
            };
            if unsafe {
                ChangeServiceConfig2W(
                    service.0,
                    SERVICE_CONFIG_SERVICE_SID_INFO,
                    (&sid as *const SERVICE_SID_INFO).cast(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            let sd = Security::from_sddl("O:BAG:BAD:P(A;;0x000f01ff;;;SY)(A;;0x000f01ff;;;BA)")?;
            if unsafe { SetServiceObjectSecurity(service.0, SECURITY_INFO, sd.0) } == 0 {
                return Err(io::Error::last_os_error());
            }
            service.verify(&image)?;
            let status = service.status()?;
            if status.dwCurrentState != SERVICE_STOPPED || status.dwProcessId != 0 {
                return Err(denied());
            }
            Ok(())
        })();
        // Roll back only a registration created by this call, via its exact
        // live handle. Never try to repair or delete an unknown service.
        if result.is_err()
            && service
                .status()
                .is_ok_and(|s| s.dwCurrentState == SERVICE_STOPPED && s.dwProcessId == 0)
        {
            unsafe {
                DeleteService(service.0);
            }
        }
        result
    }

    // Remove only the fixed, verified, stopped service registration.
    // The caller holds the machine mode lease and has checked recovery intent.
    pub(super) fn delete_stopped() -> io::Result<()> {
        use windows_sys::Win32::Storage::FileSystem::DELETE;
        let service = Self::open(DELETE)?;
        let state = service.status()?;
        if state.dwCurrentState != SERVICE_STOPPED
            || state.dwProcessId != 0
            || crate::windows_mode::recovery_pending()?
        {
            return Err(denied());
        }
        if unsafe { DeleteService(service.0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        drop(service);
        // A service marked for deletion is not proof of completed removal.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match Self::open_for_status() {
                Err(error)
                    if error.raw_os_error()
                        == Some(
                            windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST as i32,
                        ) =>
                {
                    return Ok(())
                }
                _ if std::time::Instant::now() >= deadline => return Err(denied()),
                _ => std::thread::sleep(std::time::Duration::from_millis(50)),
            }
        }
    }

    pub(super) fn status(&self) -> io::Result<SERVICE_STATUS_PROCESS> {
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0;
        if unsafe {
            QueryServiceStatusEx(
                self.0,
                SC_STATUS_PROCESS_INFO,
                (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
                std::mem::size_of_val(&status) as u32,
                &mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if status.dwServiceType != SERVICE_WIN32_OWN_PROCESS {
            return Err(denied());
        }
        Ok(status)
    }

    pub(super) fn start(&self, action: &str, digest: [u8; 32]) -> io::Result<()> {
        let action = wide(action);
        let expected = wide(&hex(digest));
        let args = [action.as_ptr(), expected.as_ptr()];
        if unsafe { StartServiceW(self.0, args.len() as u32, args.as_ptr()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

fn read_wide(buffer: &[usize], raw: *const u16) -> io::Result<std::ffi::OsString> {
    let start = buffer.as_ptr() as usize;
    let end = start + std::mem::size_of_val(buffer);
    let at = raw as usize;
    if at < start || at >= end || !at.is_multiple_of(2) {
        return Err(denied());
    }
    let units = unsafe { std::slice::from_raw_parts(raw, (end - at) / 2) };
    let length = units.iter().position(|v| *v == 0).ok_or_else(denied)?;
    if length > 32767 {
        return Err(denied());
    }
    Ok(std::ffi::OsString::from_wide(&units[..length]))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    dll_sha256: String,
    lineage: String,
}

pub(super) fn parse_manifest(text: &str) -> io::Result<([u8; 32], [u8; 32])> {
    let manifest: Manifest = toml::from_str(text).map_err(|_| denied())?;
    if manifest.version != 1 {
        return Err(denied());
    }
    Ok((
        digest(&manifest.dll_sha256).ok_or_else(denied)?,
        digest(&manifest.lineage).ok_or_else(denied)?,
    ))
}

pub(super) struct Installed {
    pub image: PathBuf,
    pub dll: PathBuf,
    pub ledger: PathBuf,
    pub dll_sha256: [u8; 32],
    pub lineage: [u8; 32],
    root: PathBuf,
    _directory: File,
    _image: File,
    _dll: File,
    _ledger: File,
}
impl Installed {
    pub(super) fn verify_current() -> io::Result<Self> {
        let root = root()?;
        layout_at(&root).map_err(super::SetupIssue::error)?;
        let directory = protected(&root, true)?;
        let image = root.join(INSTALLED_CLIENT_EXE);
        let image_file = protected(&image, false)?;
        if std::fs::canonicalize(std::env::current_exe()?)? != std::fs::canonicalize(&image)? {
            return Err(denied());
        }
        super::super::registrar::WindowsRegistrar::check_service_image(&image)?;
        let service = ServiceHandle::open_for_status()?;
        if service.status()?.dwProcessId != unsafe { GetCurrentProcessId() } {
            return Err(denied());
        }
        let dll = root.join("wintun.dll");
        let dll_file = protected(&dll, false)?;
        let ledger = root.join("ledger");
        let ledger_file = protected(&ledger, true)?;
        let mut manifest = protected(&root.join("install.toml"), false)?;
        if !(1..=4096).contains(&manifest.metadata()?.len()) {
            return Err(denied());
        }
        let mut text = String::new();
        (&mut manifest).take(4097).read_to_string(&mut text)?;
        if text.len() > 4096 {
            return Err(denied());
        }
        let (dll_sha256, lineage) = parse_manifest(&text)?;
        Ok(Self {
            image,
            dll,
            ledger,
            dll_sha256,
            lineage,
            root,
            _directory: directory,
            _image: image_file,
            _dll: dll_file,
            _ledger: ledger_file,
        })
    }

    pub(super) fn candidate(&self) -> io::Result<Candidate> {
        let path = self.root.join("anti-dpi.toml");
        let _config = protected(&path, false)?;
        let document = Document::read(&path).map_err(|_| denied())?;
        // Never allow a user-controlled privileged DAT path. Setup may stage
        // the pinned pair into the protected installation's geodata folder.
        if let Some(data) = &document.anti_dpi.geodata {
            let expected = self.root.join("geodata");
            let _directory = protected(&expected, true)?;
            if std::fs::canonicalize(&data.directory)? != std::fs::canonicalize(expected)? {
                return Err(denied());
            }
        }
        Candidate::read(&path).map_err(|_| denied())
    }
}

#[cfg(test)]
mod setup_tests {
    use super::super::SetupIssue;
    use super::*;
    #[test]
    fn scm_queries_use_aligned_buffers_within_native_byte_limit() {
        let buffer = scm_query_buffer();
        assert_eq!(std::mem::size_of_val(&buffer), 8192);
        assert!(std::mem::align_of_val(&buffer) >= std::mem::align_of::<QUERY_SERVICE_CONFIGW>());
        assert!(read_wide(&buffer, ptr::null()).is_err());
    }

    #[test]
    fn missing_or_incomplete_layout_is_not_reported_as_ready() {
        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = Scratch(std::env::temp_dir().join(format!(
            "theia-tun-installation-layout-{}-{unique}",
            std::process::id()
        )));
        std::fs::create_dir(&dir.0).unwrap();
        let root = dir.0.join("TheiaAntiDpi");
        assert_eq!(layout_at(&root), Err(SetupIssue::MissingInstallation));
        std::fs::create_dir(&root).unwrap();
        assert_eq!(layout_at(&root), Err(SetupIssue::InvalidInstallation));
        for file in [
            INSTALLED_CLIENT_EXE,
            "wintun.dll",
            "install.toml",
            "anti-dpi.toml",
        ] {
            std::fs::write(root.join(file), b"fixture").unwrap();
        }
        assert_eq!(layout_at(&root), Err(SetupIssue::InvalidInstallation));
        std::fs::create_dir(root.join("ledger")).unwrap();
        assert!(layout_at(&root).is_ok());
        std::fs::write(root.join("setup-pending"), SETUP_PENDING_MARKER).unwrap();
        assert_eq!(layout_at(&root), Err(SetupIssue::IncompleteInstallation));
        assert!(layout_for_setup(&root).is_ok());
        std::fs::remove_file(root.join("setup-pending")).unwrap();
        assert_eq!(
            layout_for_setup(&root),
            Err(SetupIssue::IncompleteInstallation)
        );
        std::fs::remove_file(root.join("wintun.dll")).unwrap();
        std::fs::create_dir(root.join("wintun.dll")).unwrap();
        assert_eq!(layout_at(&root), Err(SetupIssue::InvalidInstallation));
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;

    #[test]
    fn opened_handle_refuses_a_second_hardlink() {
        let root =
            std::env::temp_dir().join(format!("theia-protected-link-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let original = root.join("original");
        let alias = root.join("alias");
        std::fs::write(&original, b"unchanged").unwrap();
        let file = File::open(&original).unwrap();
        assert!(verify_single_link(&file).is_ok());
        std::fs::hard_link(&original, &alias).unwrap();
        assert_eq!(
            verify_single_link(&file).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        std::fs::remove_file(alias).unwrap();
        assert!(verify_single_link(&file).is_ok());
        drop(file);
        assert_eq!(std::fs::read(&original).unwrap(), b"unchanged");
        std::fs::remove_file(original).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
