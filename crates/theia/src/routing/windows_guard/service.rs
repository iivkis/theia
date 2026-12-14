//! Protected SCM service entry point for standalone TUN. Service start
//! arguments contain only an operation and an exact policy digest.
//! No arbitrary path, route, socket, executable or filter IPC.
mod diagnostic_pipe;
mod installation;
mod pipe;
pub mod setup;
use super::{
    denied,
    identity::INSTALLED_CLIENT_EXE,
    owner::{MachineOwner, MachineReservation},
};
use crate::{
    anti_dpi::{authority::Candidate, session::Control},
    config::IngressMode,
    diagnostics::{self, io_stage, Value},
    routing::{
        carrier_socket::windows_route_binding,
        tun_ledger::store::Store,
        wintun::{Driver, PhysicalInterface},
    },
};
use installation::{Installed, ServiceHandle, SERVICE_NAME};
use std::{
    io,
    net::SocketAddr,
    os::windows::{ffi::OsStrExt, fs::MetadataExt},
    path::PathBuf,
    ptr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR},
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT},
    System::Services::*,
};

static STOP: AtomicBool = AtomicBool::new(false);
static SERVICE_FAILED: AtomicBool = AtomicBool::new(false);

// Keep the machine owner, ring, ledger and control futures in block_on
// on the service thread. Only the already-spawned Send worker futures
// execute on this bounded pool. Synchronous WFP/file observations in a
// DNS worker must not occupy the sole actor executor. The registrar
// still serializes its native session/transactions under its State mutex.
fn owner_runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("theia-tun-worker")
        .enable_all()
        .build()
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
pub(super) fn hex(bytes: [u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut result = String::with_capacity(64);
    for b in bytes {
        let _ = write!(result, "{b:02x}");
    }
    result
}
pub(super) fn digest(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut bytes = [0; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    (bytes != [0; 32]).then_some(bytes)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Operation {
    Connect,
    ConnectReviewed,
    ConnectNew,
    Enroll,
    Apply,
}
fn operation(args: &[String]) -> io::Result<Option<(Operation, [u8; 32])>> {
    match args {
        [] => Ok(None), // no auto-connect, including after reboot
        [action, expected] => {
            let action = match action.as_str() {
                "connect" => Operation::Connect,
                "connect-reviewed" => Operation::ConnectReviewed,
                "connect-new" => Operation::ConnectNew,
                "enroll" => Operation::Enroll,
                "apply" => Operation::Apply,
                _ => return Err(denied()),
            };
            Ok(Some((action, digest(expected).ok_or_else(denied)?)))
        }
        _ => Err(denied()),
    }
}

fn report(handle: SERVICE_STATUS_HANDLE, state: u32, failure: u32) -> io::Result<()> {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: if failure != 0 {
            ERROR_SERVICE_SPECIFIC_ERROR
        } else {
            0
        },
        dwServiceSpecificExitCode: failure,
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { 60000 } else { 0 },
    };
    if unsafe { SetServiceStatus(handle, &status) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
unsafe extern "system" fn handler(
    control: u32,
    _: u32,
    _: *mut std::ffi::c_void,
    _: *mut std::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            STOP.store(true, Ordering::Release);
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn read_args(argc: u32, argv: *mut *mut u16) -> io::Result<Vec<String>> {
    if !(1..=3).contains(&argc) || argv.is_null() {
        return Err(denied());
    }
    let mut args = Vec::new();
    for i in 1..argc as usize {
        let p = unsafe { *argv.add(i) };
        if p.is_null() {
            return Err(denied());
        }
        let mut len = 0;
        while len < 128 && unsafe { *p.add(len) } != 0 {
            len += 1;
        }
        if len == 128 {
            return Err(denied());
        }
        let value = String::from_utf16(unsafe { std::slice::from_raw_parts(p, len) })
            .map_err(|_| denied())?;
        if !value.is_ascii() {
            return Err(denied());
        }
        args.push(value);
    }
    Ok(args)
}
unsafe extern "system" fn service_main(argc: u32, argv: *mut *mut u16) {
    let name = wide(SERVICE_NAME);
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), ptr::null()) };
    if handle.is_null() {
        SERVICE_FAILED.store(true, Ordering::Release);
        return;
    }
    let result = std::panic::catch_unwind(|| -> io::Result<()> {
        report(handle, SERVICE_START_PENDING, 0)?;
        let args = read_args(argc, argv)?;
        crate::diag!(Info, "tun_owner", "verify_installation_started");
        let installed = ConnectIssue::Installation.at(Installed::verify_current())?;
        crate::diag!(Info, "tun_owner", "verify_installation_completed");
        let Some((action, expected)) = operation(&args)? else {
            return Ok(());
        };
        let label = match action {
            Operation::Connect => "connect",
            Operation::ConnectReviewed => "connect-reviewed",
            Operation::ConnectNew => "connect-new",
            Operation::Enroll => "enroll",
            Operation::Apply => "apply",
        };
        crate::diag!(
            Info,
            "tun_owner",
            "operation_started",
            "operation" = Value::Label(label)
        );
        run_operation(installed, action, expected, handle)
    });
    match &result {
        Ok(Ok(())) => crate::diag!(Info, "tun_owner", "operation_completed"),
        Ok(Err(error)) => crate::diag!(
            Error,
            "tun_owner",
            "operation_failed",
            "os_code" = Value::Count(u64::from(error.raw_os_error().unwrap_or(0) as u32)),
            "service_code" = Value::Count(u64::from(
                ConnectIssue::from_error(error)
                    .unwrap_or(ConnectIssue::Stopped)
                    .code()
            ))
        ),
        Err(_) => crate::diag!(Error, "tun_owner", "operation_panicked"),
    };
    let failure = match &result {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => ConnectIssue::from_error(error)
            .unwrap_or(ConnectIssue::Stopped)
            .code(),
        Err(_) => ConnectIssue::Runtime.code(),
    };
    SERVICE_FAILED.store(failure != 0, Ordering::Release);
    let _ = report(handle, SERVICE_STOPPED, failure);
}

// Before installation there is no protected executable directory; keep
// bootstrap diagnostics separate from the pending inventory. Once installed,
// the machine logger lives beside the installed executable as well.
fn protected_trace_directory() -> io::Result<PathBuf> {
    let root = installation::root()?;
    let parent = root.parent().ok_or_else(denied)?;
    for part in parent.ancestors() {
        if part.as_os_str().is_empty() {
            break;
        }
        let meta = std::fs::symlink_metadata(part)?;
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(denied());
        }
    }
    let path = if installation::layout_at(&root).is_ok() {
        let _root = installation::protected(&root, true)?;
        let _image = installation::protected(&root.join(INSTALLED_CLIENT_EXE), false)?;
        root.join("logs")
    } else {
        parent.join(crate::windows_paths::MACHINE_LOG_DIR)
    };
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let security = super::Security::from_sddl("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)")?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: security.0,
        bInheritHandle: 0,
    };
    // SAFETY: NUL-terminated path and live SECURITY_ATTRIBUTES/descriptor.
    if unsafe { CreateDirectoryW(name.as_ptr(), &attrs) } == 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    installation::protected(&path, true)?;
    Ok(path)
}

/// Retain the checked directory handle across protected trace operations.
pub(crate) fn pin_machine_directory(path: &std::path::Path) -> io::Result<std::fs::File> {
    installation::protected(path, true)
}

/// Validate the actual regular-file handle, including callers that need
/// shared read access to a live writer instead of an exclusive read pin.
pub(crate) fn verify_machine_file(file: &std::fs::File) -> io::Result<()> {
    if !crate::bounded_input::regular_file(&file.metadata()?) {
        return Err(denied());
    }
    installation::verify_file_acl(file)?;
    installation::verify_single_link(file)
}

/// Atomically create machine trace files with the same explicit admin/SYSTEM
/// security as the non-inheriting protected directory. A default process
/// DACL would otherwise make interactive and LocalSystem traces incompatible.
pub(crate) fn machine_file(path: &std::path::Path, lock: bool) -> io::Result<std::fs::File> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::{
        Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{
            CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            OPEN_ALWAYS,
        },
    };
    if !crate::bounded_input::explicit_file_path(path) {
        return Err(denied());
    }
    let _parent = pin_machine_directory(path.parent().ok_or_else(denied)?)?;
    let security = super::Security::from_sddl("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)")?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: security.0,
        bInheritHandle: 0,
    };
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // Caller holds the verified protected-directory scope. Existing locks
    // are opened without following reparse points; security attributes only
    // apply to newly created objects, never rewrite an existing object's ACL.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE | FILE_READ_ATTRIBUTES | if lock { GENERIC_READ } else { 0 },
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &attrs,
            if lock { OPEN_ALWAYS } else { CREATE_NEW },
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { std::fs::File::from_raw_handle(handle) };
    verify_machine_file(&file)?;
    Ok(file)
}

/// Read only the fixed, verified machine trace directory. Export never
/// requests elevation, creates an installation, or uses caller paths.
pub(crate) fn export_machine_trace() -> io::Result<Vec<PathBuf>> {
    let root = installation::root()?;
    let bootstrap = root
        .parent()
        .ok_or_else(denied)?
        .join(crate::windows_paths::MACHINE_LOG_DIR);
    let mut exports = Vec::new();
    let mut last_error = None;
    for directory in [root.join("logs"), bootstrap] {
        // Retain the verified directory handle for the duration of the export.
        match installation::protected(&directory, true)
            .and_then(|_pin| diagnostics::export_from(&directory, true))
        {
            Ok(path) => exports.push(path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => last_error = Some(error),
        }
    }
    if exports.is_empty() {
        return Err(last_error.unwrap_or_else(|| io::ErrorKind::NotFound.into()));
    }
    Ok(exports)
}

pub fn init_diagnostics() {
    diagnostics::init_protected(protected_trace_directory().ok().as_deref());
}

/// The installed executable must not create an unverified log directory
/// with its interactive token. Use the same fixed machine location as SCM.
pub fn init_installed_diagnostics() -> bool {
    let installed = installation::root()
        .and_then(|root| std::fs::canonicalize(root.join(INSTALLED_CLIENT_EXE)));
    let actual = std::env::current_exe().and_then(std::fs::canonicalize);
    if matches!((actual, installed), (Ok(actual), Ok(installed)) if actual == installed) {
        init_diagnostics();
        true
    } else {
        false
    }
}

pub fn dispatch() -> io::Result<()> {
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if SERVICE_FAILED.load(Ordering::Acquire) {
        return Err(denied());
    }
    Ok(())
}

fn run_operation(
    installed: Installed,
    action: Operation,
    expected: [u8; 32],
    handle: SERVICE_STATUS_HANDLE,
) -> io::Result<()> {
    let candidate = connect_stage(ConnectIssue::Policy, "read_installed_candidate", || {
        installed.candidate()
    })?;
    if candidate.digest() != expected
        || candidate.document().anti_dpi.ingress_mode != IngressMode::Tun
    {
        return Err(ConnectIssue::Policy.error());
    }
    // No publication or preparation may outlive this exact reservation.
    // Even plain Connect acquires before activating the saved policy.
    let reservation = ConnectIssue::Owner.at(MachineReservation::acquire())?;
    match action {
        Operation::Enroll => {
            // Explicit initial enrollment; no missing-ledger reset on Connect.
            let store =
                Store::enroll(&installed.ledger, installed.lineage).map_err(|_| denied())?;
            candidate.enroll(expected).map_err(|_| denied())?;
            drop(store);
            return Ok(());
        }
        Operation::Apply => {
            let _store = Store::open(&installed.ledger, installed.lineage).map_err(|_| denied())?;
            candidate.apply(expected).map_err(|_| denied())?;
            return Ok(());
        }
        Operation::ConnectReviewed | Operation::ConnectNew => {
            // The one reviewed Connect authorizes publication of exactly
            // this saved digest. Never recreate a missing ledger/floor for
            // an existing lineage; new enrollment must positively prove
            // no previous ledger and no policy floor under machine lease.
            let settings = &candidate.document().anti_dpi;
            if !settings.consent.direct_egress
                || settings.resolver.is_none()
                || STOP.load(Ordering::Acquire)
            {
                return Err(ConnectIssue::Policy.error());
            }
            if action == Operation::ConnectNew {
                if !crate::anti_dpi::authority::tun_floor_absent(candidate.path())
                    .map_err(|_| ConnectIssue::Policy.error())?
                    || ConnectIssue::Policy
                        .at(std::fs::read_dir(&installed.ledger))?
                        .next()
                        .is_some()
                {
                    return Err(ConnectIssue::Policy.error());
                }
                let _store = connect_stage(ConnectIssue::Policy, "enroll_ledger", || {
                    Store::enroll(&installed.ledger, installed.lineage).map_err(|_| denied())
                })?;
                connect_stage(ConnectIssue::Policy, "enroll_policy", || {
                    candidate.enroll(expected).map_err(|_| denied())
                })?;
            } else {
                let _store = connect_stage(ConnectIssue::Policy, "verify_ledger", || {
                    Store::open(&installed.ledger, installed.lineage).map_err(|_| denied())
                })?;
                connect_stage(ConnectIssue::Policy, "apply_policy", || {
                    candidate.apply(expected).map_err(|_| denied())
                })?;
            }
        }
        Operation::Connect => {}
    }
    let active = Arc::new(connect_stage(
        ConnectIssue::Policy,
        "activate_policy",
        || candidate.activate().map_err(|_| denied()),
    )?);
    let settings = &active.document().anti_dpi;
    if !settings.consent.direct_egress || STOP.load(Ordering::Acquire) {
        return Err(ConnectIssue::Policy.error());
    }
    let resolver = settings
        .resolver
        .as_ref()
        .ok_or_else(|| ConnectIssue::Policy.error())?;
    let controls: Vec<_> = resolver
        .bootstrap
        .iter()
        .map(|ip| SocketAddr::new(*ip, 443))
        .collect();
    let mut index = None;
    for peer in &controls {
        let (_, actual) =
            windows_route_binding(*peer).ok_or_else(|| ConnectIssue::PhysicalScope.error())?;
        if index.is_some_and(|prior| prior != actual) {
            return Err(ConnectIssue::PhysicalScope.error());
        }
        index = Some(actual);
    }
    let physical = connect_stage(
        ConnectIssue::PhysicalScope,
        "pin_physical_interface",
        || PhysicalInterface::pin(index.ok_or_else(denied)?),
    )?;
    // Refuse existing foreign VPN/forwarding scopes before native mutation.
    connect_stage(ConnectIssue::PhysicalScope, "verify_physical_scope", || {
        physical.verify()
    })?;
    let store = connect_stage(ConnectIssue::Policy, "open_ledger", || {
        Store::open(&installed.ledger, installed.lineage).map_err(|_| denied())
    })?;
    let driver = connect_stage(ConnectIssue::Driver, "load_wintun", || unsafe {
        Driver::load_verified(&installed.dll, installed.dll_sha256)
    })?;
    let (control, commands) = Control::channel().map_err(|_| ConnectIssue::Runtime.error())?;
    let runtime = ConnectIssue::Runtime.at(owner_runtime())?;
    runtime.block_on(async {
        let server = connect_stage(ConnectIssue::ControlPipe, "bind_control_pipe", || pipe::Server::bind(control.clone()))?;
        let diagnostics = connect_stage(ConnectIssue::ControlPipe, "bind_diagnostic_pipe", || diagnostic_pipe::Server::bind(control.clone(), installation::root()?.join("anti-dpi.toml")))?;
        let owner = connect_stage(ConnectIssue::Owner, "prepare_machine_owner", || unsafe { MachineOwner::prepare(reservation, driver, &installed.image, physical, expected, &controls, || STOP.load(Ordering::Acquire)) })?;
        if STOP.load(Ordering::Acquire) {
            // Drop retains durable Guard/intent; no admission after STOP.
            return Err(ConnectIssue::Owner.error());
        }
        let work = crate::local_proxy::run_owned_tun(active, expected, owner, store, control.clone(), commands, || STOP.load(Ordering::Acquire));
        tokio::pin!(work);
        let serving = server.serve();
        tokio::pin!(serving);
        let diagnostic_serving = diagnostics.serve();
        tokio::pin!(diagnostic_serving);
        let mut interval = tokio::time::interval(Duration::from_millis(100));
        let mut running = false;
        let mut stopping = false;
        loop {
            tokio::select! {
                biased;
                result = &mut work => {
                    if result.is_err() { crate::diag!(Error, "tun_service", "runtime_failed"); }
                    else { crate::diag!(Info, "tun_service", "runtime_finished"); }
                    return result.map_err(|_| ConnectIssue::Runtime.error());
                },
                result = &mut diagnostic_serving => {
                    control.disconnect();
                    crate::diag!(Error, "tun_service", "diagnostic_pipe_stopped", "failed" = Value::Flag(result.is_err()));
                    return Err(ConnectIssue::ControlPipe.error());
                }
                result = &mut serving => {
                    control.disconnect();
                    crate::diag!(Error, "tun_service", "control_pipe_stopped", "failed" = Value::Flag(result.is_err()));
                    return Err(ConnectIssue::ControlPipe.error());
                }
                _ = interval.tick() => {
                    if STOP.load(Ordering::Acquire) {
                        if !stopping { report(handle, SERVICE_STOP_PENDING, 0)?; stopping = true; }
                        control.disconnect(); // SCM stop is not scope release
                    } else if control.status().admitting && !running {
                        report(handle, SERVICE_RUNNING, 0)?;
                        running = true;
                        crate::diag!(Info, "tun_service", "admission_ready");
                    }
                }
            }
        }
    })
}

/// Classify state by the fixed installed root or ledger, never by a
/// user-supplied filename or the identity of the current process. The
/// canonical Program Files directory is known even before installation.
pub(crate) fn machine_state_parent(path: &std::path::Path) -> io::Result<Option<std::fs::File>> {
    let root = installation::root()?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let actual = std::fs::canonicalize(parent)?;
    let expected = std::fs::canonicalize(root.parent().ok_or_else(denied)?)?
        .join(crate::windows_paths::MACHINE_DIR);
    let ledger = expected.join("ledger");
    let same = |a: &std::path::Path, b: &std::path::Path| {
        a.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
    };
    if !same(&actual, &expected) && !same(&actual, &ledger) {
        return Ok(None);
    }
    let _root = installation::protected(&root, true)?;
    // Reject reparse ancestry even when canonicalization reaches our root.
    installation::protected(&std::path::absolute(parent)?, true).map(Some)
}

/// Read protected state with its exact ACL checked on the actual handle.
/// Keep the directory pin and bound the read, without weakening per-user ACLs.
pub(crate) fn read_machine_state(
    path: &std::path::Path,
    limit: u64,
) -> io::Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
    use std::io::Read;
    let Some(_parent) = machine_state_parent(path)? else {
        return Ok(None);
    };
    let file = installation::protected(&std::path::absolute(path)?, false)?;
    if file.metadata()?.len() > limit {
        return Err(denied());
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take(limit.checked_add(1).ok_or_else(denied)?)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(denied());
    }
    Ok(Some(bytes))
}

/// Only the exact installed machine policy may be edited with a machine ACL.
/// Keep both native mode exclusion and the verified parent handle through CAS.
pub(crate) fn machine_policy_lease(
    path: &std::path::Path,
) -> io::Result<Option<(crate::windows_mode::ModeLease, std::fs::File)>> {
    if path
        .file_name()
        .and_then(|s| s.to_str())
        .is_none_or(|s| !s.eq_ignore_ascii_case("anti-dpi.toml"))
    {
        return Ok(None);
    }
    let root = installation::root()?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    if !root.exists() || std::fs::canonicalize(parent)? != std::fs::canonicalize(&root)? {
        return Ok(None);
    }
    let lease = crate::windows_mode::ModeLease::machine()?;
    if crate::windows_mode::recovery_pending()? {
        return Err(denied());
    }
    // Pin the caller's actual ancestry, not merely the canonical root.
    // In particular, a junction resolving to our root is not permission
    // to write through that junction, even if the leaf does not yet exist.
    let directory = installation::protected(&std::path::absolute(parent)?, true)?;
    if std::fs::canonicalize(parent)? != std::fs::canonicalize(&root)? {
        return Err(denied());
    }
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            installation::protected(&std::path::absolute(path)?, false)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    Ok(Some((lease, directory)))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SetupIssue {
    MissingInstallation,
    IncompleteInstallation,
    MaintenancePending,
    RetirementPending,
    WrongPolicy,
    Administrator,
    MissingService,
    InvalidInstallation,
}
impl std::fmt::Display for SetupIssue {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::MissingInstallation => "Install the protected TUN service and Wintun first",
            Self::IncompleteInstallation => {
                "Protected TUN installation is incomplete; repair it before connecting"
            }
            Self::MaintenancePending => "An executable update is incomplete; resume the exact reviewed update before connecting",
            Self::RetirementPending => "TUN components are retired or their restoration is incomplete; use reviewed reinstall",
            Self::WrongPolicy => {
                "Open the installed Program Files\\TheiaAntiDpi\\anti-dpi.toml policy"
            }
            Self::Administrator => "Open the TUN management panel as administrator",
            Self::MissingService => {
                "Theia Anti-DPI TUN service is not installed; repair the protected installation"
            }
            Self::InvalidInstallation => {
                "Protected TUN installation or service configuration could not be verified"
            }
        })
    }
}
impl std::error::Error for SetupIssue {}
impl SetupIssue {
    pub(super) fn error(self) -> io::Error {
        io::Error::other(self)
    }
    pub(super) fn from_layout_error(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::NotFound => Self::IncompleteInstallation,
            io::ErrorKind::PermissionDenied => Self::Administrator,
            _ => Self::InvalidInstallation,
        }
    }
    pub(crate) fn from_error(error: &io::Error) -> Option<Self> {
        error.get_ref()?.downcast_ref::<Self>().copied()
    }
    fn from_service_error(error: &io::Error) -> Self {
        use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SERVICE_DOES_NOT_EXIST};
        match error.raw_os_error() {
            Some(code) if code == ERROR_SERVICE_DOES_NOT_EXIST as i32 => Self::MissingService,
            Some(code) if code == ERROR_ACCESS_DENIED as i32 => Self::Administrator,
            _ => Self::InvalidInstallation,
        }
    }
}

// Fixed service-specific codes cross SCM and the authenticated UI broker.
// No provider text, paths or untrusted service output crosses the UI boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub(crate) enum ConnectIssue {
    Policy = 44,
    Scm = 45,
    Timeout = 46,
    Stopped = 47,
    ControlPipe = 48,
    ReadyBinding = 49,
    Installation = 50,
    PhysicalScope = 51,
    Driver = 52,
    Owner = 53,
    Runtime = 54,
}

impl ConnectIssue {
    pub(crate) fn code(self) -> u32 {
        self as u32
    }
    pub(crate) fn from_code(code: u32) -> Option<Self> {
        Some(match code {
            44 => Self::Policy,
            45 => Self::Scm,
            46 => Self::Timeout,
            47 => Self::Stopped,
            48 => Self::ControlPipe,
            49 => Self::ReadyBinding,
            50 => Self::Installation,
            51 => Self::PhysicalScope,
            52 => Self::Driver,
            53 => Self::Owner,
            54 => Self::Runtime,
            _ => return None,
        })
    }
    pub(crate) fn from_error(error: &io::Error) -> Option<Self> {
        error.get_ref()?.downcast_ref::<Self>().copied()
    }
    pub(crate) fn message(self) -> String {
        let detail = match self {
            Self::Policy => "Не удалось подтвердить или применить защищённую политику TUN.",
            Self::Scm => "Windows не подтвердила запуск или состояние службы TUN.",
            Self::Timeout => "Служба не достигла готовности за отведённое время.",
            Self::Stopped => "Служба завершилась до подтверждения подключения.",
            Self::ControlPipe => "Не удалось подтвердить защищённый канал управления службы.",
            Self::ReadyBinding => "Служба не подтвердила готовность нужной ревизии TUN.",
            Self::Installation => "Не удалось проверить защищённые компоненты установки TUN.",
            Self::PhysicalScope => {
                "Не удалось подтвердить физический сетевой интерфейс или маршруты DNS."
            }
            Self::Driver => "Не удалось загрузить проверенный Wintun.",
            Self::Owner => {
                "Не удалось подготовить системный адаптер, защиту или сетевые настройки TUN."
            }
            Self::Runtime => "Сетевой процесс TUN завершился или не запустился.",
        };
        format!(
            "TUN-{}: {detail} Проверьте восстановление сети. Журналы: F8.",
            self.code()
        )
    }
    pub(super) fn error(self) -> io::Error {
        io::Error::other(self)
    }
    pub(super) fn at<T>(self, result: io::Result<T>) -> io::Result<T> {
        result.map_err(|error| {
            crate::diag!(
                Warn,
                "tun_service",
                "connect_failure",
                "phase" = Value::Count(u64::from(self.code())),
                "os_code" = Value::Count(u64::from(error.raw_os_error().unwrap_or(0) as u32))
            );
            self.error()
        })
    }
    fn stopped(status: &SERVICE_STATUS_PROCESS) -> Self {
        if status.dwWin32ExitCode == ERROR_SERVICE_SPECIFIC_ERROR {
            Self::from_code(status.dwServiceSpecificExitCode).unwrap_or(Self::Stopped)
        } else {
            Self::Stopped
        }
    }
}

impl std::fmt::Display for ConnectIssue {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(&self.message())
    }
}
impl std::error::Error for ConnectIssue {}

fn connect_stage<T>(
    issue: ConnectIssue,
    stage: &'static str,
    work: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    issue.at(io_stage("tun_service", stage, work))
}

fn installed_candidate(candidate: &Candidate) -> io::Result<()> {
    installation::setup_policy(candidate.path())
}
fn startable_service() -> io::Result<ServiceHandle> {
    ServiceHandle::open_for_start().map_err(|error| SetupIssue::from_service_error(&error).error())
}

pub async fn connect(candidate: Candidate, expected: [u8; 32]) -> io::Result<String> {
    connect_operation(candidate, expected, "connect").await
}

/// TUI-only composition of explicitly reviewed publication and connection.
pub(crate) async fn connect_reviewed(
    candidate: Candidate,
    expected: [u8; 32],
    enroll: bool,
) -> io::Result<String> {
    connect_operation(
        candidate,
        expected,
        if enroll {
            "connect-new"
        } else {
            "connect-reviewed"
        },
    )
    .await
}

async fn connect_operation(
    candidate: Candidate,
    expected: [u8; 32],
    operation: &'static str,
) -> io::Result<String> {
    if candidate.digest() != expected
        || candidate.document().anti_dpi.ingress_mode != IngressMode::Tun
    {
        return Err(ConnectIssue::Policy.error());
    }
    // Caller-side exact saved/applied policy is checked before invoking SCM.
    // The service independently reads the fixed protected installation.
    ConnectIssue::Installation.at(installed_candidate(&candidate))?;
    // Only LocalSystem verifies the protected applied floor.
    let service = ConnectIssue::Scm.at(startable_service())?;
    let state = ConnectIssue::Scm.at(service.status())?;
    if state.dwCurrentState == SERVICE_STOPPED {
        ConnectIssue::Scm.at(service.start(operation, expected))?;
    } else if state.dwCurrentState != SERVICE_RUNNING
        && state.dwCurrentState != SERVICE_START_PENDING
    {
        return Err(ConnectIssue::Scm.error());
    }
    for _ in 0..600 {
        let state = ConnectIssue::Scm.at(service.status())?;
        if state.dwCurrentState == SERVICE_RUNNING {
            let status = ConnectIssue::ControlPipe.at(pipe::query(&service, "status").await)?;
            if pipe::connected_binding(&status).is_some_and(|binding| binding.digest == expected) {
                return Ok("Windows TUN connected; machine WFP and capture ready.".into());
            }
            return Err(ConnectIssue::ReadyBinding.error());
        }
        if state.dwCurrentState == SERVICE_STOPPED {
            crate::diag!(
                Warn,
                "tun_service",
                "startup_stopped",
                "os_code" = Value::Count(u64::from(state.dwWin32ExitCode)),
                "service_code" = Value::Count(u64::from(state.dwServiceSpecificExitCode))
            );
            return Err(ConnectIssue::stopped(&state).error());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(ConnectIssue::Timeout.error())
}

/// Administrative publication of the fixed protected machine policy.
/// Setup does not start capture or change WFP.
pub async fn publish(candidate: Candidate, expected: [u8; 32], enroll: bool) -> io::Result<String> {
    if candidate.digest() != expected
        || candidate.document().anti_dpi.ingress_mode != IngressMode::Tun
    {
        return Err(denied());
    }
    installed_candidate(&candidate)?;
    let service = startable_service()?;
    if service.status()?.dwCurrentState != SERVICE_STOPPED {
        return Err(denied());
    }
    service.start(if enroll { "enroll" } else { "apply" }, expected)?;
    for _ in 0..600 {
        let status = service.status()?;
        if status.dwCurrentState == SERVICE_STOPPED {
            return if status.dwWin32ExitCode == 0 {
                Ok("Protected TUN policy published; no capture or WFP changes.".into())
            } else {
                Err(denied())
            };
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(io::ErrorKind::TimedOut.into())
}

pub(crate) use diagnostic_pipe::{
    diagnostic_binding, preview_diagnostic, run_diagnostic, DiagnosticTicket,
};

pub(crate) async fn release_preview() -> io::Result<[u8; 32]> {
    let service = ServiceHandle::open_for_status()?;
    let status = pipe::query(&service, "status").await?;
    let binding = pipe::connected_binding(&status).ok_or_else(denied)?;
    Ok(pipe::confirm(binding))
}

pub async fn disconnect(confirm: Option<[u8; 32]>) -> io::Result<String> {
    let service = ServiceHandle::open_for_status()?;
    pipe::disconnect(&service, confirm).await
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UiState {
    Unavailable(SetupIssue),
    Disconnected,
    Preparing,
    Connected,
    Stopping,
    Recovery,
    Unknown,
}
impl UiState {
    pub(crate) fn busy(self) -> bool {
        matches!(
            self,
            Self::Preparing | Self::Connected | Self::Stopping | Self::Recovery | Self::Unknown
        )
    }
}
pub(crate) async fn ui_state(path: &std::path::Path) -> UiState {
    let pending = match crate::windows_mode::recovery_pending() {
        Ok(value) => value,
        Err(_) => return UiState::Unknown,
    };
    let service = match ServiceHandle::open_for_status() {
        Ok(service) => service,
        Err(error) => {
            return if pending {
                UiState::Recovery
            } else {
                let issue = installation::setup_policy(path)
                    .err()
                    .as_ref()
                    .and_then(SetupIssue::from_error)
                    .unwrap_or_else(|| SetupIssue::from_service_error(&error));
                UiState::Unavailable(issue)
            }
        }
    };
    let state = match service.status() {
        Ok(state) => state,
        Err(_) => return UiState::Unknown,
    };
    match state.dwCurrentState {
        SERVICE_RUNNING => {
            if pipe::query(&service, "status")
                .await
                .ok()
                .and_then(|line| pipe::connected_binding(&line))
                .is_some()
            {
                UiState::Connected
            } else {
                UiState::Unknown
            }
        }
        SERVICE_START_PENDING => UiState::Preparing,
        SERVICE_STOP_PENDING => UiState::Stopping,
        SERVICE_STOPPED if pending => UiState::Recovery,
        SERVICE_STOPPED => match installation::setup_policy(path) {
            Ok(()) => UiState::Disconnected,
            Err(error) => UiState::Unavailable(
                SetupIssue::from_error(&error).unwrap_or(SetupIssue::InvalidInstallation),
            ),
        },
        _ => UiState::Unknown,
    }
}
pub(crate) fn recovery_confirmation(preview: &str) -> Option<[u8; 32]> {
    preview
        .lines()
        .last()?
        .strip_prefix("Run: theia anti-dpi tun-recover --confirm ")
        .and_then(digest)
}

pub async fn status() -> io::Result<String> {
    let service = ServiceHandle::open_for_status()?;
    let state = service.status()?;
    if state.dwCurrentState != SERVICE_RUNNING {
        return if crate::windows_mode::recovery_pending()? {
            Ok("TUN recovery required: protected machine intent remains; traffic may be blocked. Use elevated anti-dpi tun-recover.".into())
        } else {
            Ok("TUN disconnected; no recorded machine protection.".into())
        };
    }
    pipe::query(&service, "status").await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owner_thread_progresses_while_scoped_workers_are_in_synchronous_calls() {
        let runtime = owner_runtime().unwrap();
        let owner = std::thread::current().id();
        runtime.block_on(async {
            let (started_a, ready_a) = tokio::sync::oneshot::channel();
            let (started_b, ready_b) = tokio::sync::oneshot::channel();
            let (release_a, wait_a) = std::sync::mpsc::channel();
            let (release_b, wait_b) = std::sync::mpsc::channel();
            // The synchronous wait deliberately stands in for a native
            // readback. On a current-thread runtime this cannot complete
            // while the owner future is waiting for both worker entries.
            let a = tokio::spawn(async move {
                started_a.send(std::thread::current().id()).unwrap();
                wait_a.recv_timeout(Duration::from_secs(2)).unwrap();
            });
            let b = tokio::spawn(async move {
                started_b.send(std::thread::current().id()).unwrap();
                wait_b.recv_timeout(Duration::from_secs(2)).unwrap();
            });
            let (a_thread, b_thread) = tokio::time::timeout(
                Duration::from_secs(2),
                async { tokio::join!(ready_a, ready_b) },
            )
            .await
            .expect("both worker entries while the owner remains runnable");
            let a_thread = a_thread.unwrap();
            let b_thread = b_thread.unwrap();
            assert_eq!(std::thread::current().id(), owner);
            assert_ne!(a_thread, owner);
            assert_ne!(b_thread, owner);
            assert_ne!(a_thread, b_thread);
            release_a.send(()).unwrap();
            release_b.send(()).unwrap();
            a.await.unwrap();
            b.await.unwrap();
        });
    }

    #[test]
    fn connect_issues_round_trip_only_known_service_specific_codes() {
        for code in 44..=54 {
            let issue = ConnectIssue::from_code(code).unwrap();
            assert_eq!(issue.code(), code);
            assert_eq!(ConnectIssue::from_error(&issue.error()), Some(issue));
            #[cfg(feature = "client-runtime")]
            {
                let cli = crate::CliError::tun_connect(issue.error());
                assert_eq!(cli, crate::CliError::TunConnect(code));
                assert!(cli.to_string().starts_with(&format!("TUN-{code}:")));
                assert_eq!(cli.exit_code(), 2);
            }
            let status = SERVICE_STATUS_PROCESS {
                dwWin32ExitCode: ERROR_SERVICE_SPECIFIC_ERROR,
                dwServiceSpecificExitCode: code,
                ..Default::default()
            };
            assert_eq!(ConnectIssue::stopped(&status), issue);
            assert!(issue.message().contains("F8"));
        }
        for code in [0, 1, 39, 43, 55, u32::MAX] {
            assert_eq!(ConnectIssue::from_code(code), None);
        }
        let status = SERVICE_STATUS_PROCESS {
            dwWin32ExitCode: 5,
            dwServiceSpecificExitCode: 52,
            ..Default::default()
        };
        assert_eq!(ConnectIssue::stopped(&status), ConnectIssue::Stopped);
    }

    #[test]
    fn setup_issues_are_distinct_from_recovery_and_os_errors() {
        for issue in [
            SetupIssue::MissingInstallation,
            SetupIssue::IncompleteInstallation,
            SetupIssue::MaintenancePending,
            SetupIssue::RetirementPending,
            SetupIssue::WrongPolicy,
            SetupIssue::Administrator,
            SetupIssue::MissingService,
            SetupIssue::InvalidInstallation,
        ] {
            assert_eq!(SetupIssue::from_error(&issue.error()), Some(issue));
            assert!(!UiState::Unavailable(issue).busy());
        }
        assert!(UiState::Recovery.busy());
        assert_eq!(
            SetupIssue::from_error(&io::Error::from_raw_os_error(3)),
            None
        );
    }
    #[test]
    fn scm_never_autoconnects_or_accepts_unbounded_parameters() {
        assert_eq!(operation(&[]).unwrap(), None);
        let pin = hex([7; 32]);
        assert_eq!(
            operation(&["connect".into(), pin.clone()]).unwrap(),
            Some((Operation::Connect, [7; 32]))
        );
        assert_eq!(
            operation(&["connect-reviewed".into(), pin.clone()]).unwrap(),
            Some((Operation::ConnectReviewed, [7; 32]))
        );
        assert_eq!(
            operation(&["connect-new".into(), pin.clone()]).unwrap(),
            Some((Operation::ConnectNew, [7; 32]))
        );
        assert!(operation(&["connect-new".into(), "00".repeat(32)]).is_err());
        assert!(operation(&["connect".into(), pin.clone(), "C:\\foreign".into()]).is_err());
        assert!(operation(&["connect".into(), "00".repeat(32)]).is_err());
        assert!(operation(&["release".into(), pin]).is_err());
    }
}
