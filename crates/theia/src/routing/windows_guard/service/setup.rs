//! Explicit first-install helper. The unprivileged panel never executes a
//! mutable downloaded script or a shell command derived from configuration.
//! The fixed elevated entry copies a pinned snapshot and installs only the
//! protected demand-start owner. Neither setup nor opening the panel Connects.
mod broker;
mod job;
mod maintenance;
mod staging;
pub(crate) use broker::{Broker, BrokerPlan, BrokerView};
pub(crate) use maintenance::Operation as MaintenanceOperation;

use super::super::identity::{INSTALLED_CLIENT_EXE, PREVIOUS_CLIENT_EXE};
use super::{
    digest, hex,
    installation::{self, ServiceHandle},
};
use crate::{
    anti_dpi::Document,
    config::IngressMode,
    diagnostics::{self, Value},
    routing::geodata,
    windows_mode,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr,
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc,
    },
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_CANCELLED, ERROR_SERVICE_DOES_NOT_EXIST, HANDLE, WAIT_OBJECT_0,
    },
    Storage::FileSystem::{
        MoveFileExW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    },
    System::{
        Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED},
        Services::SERVICE_STOPPED,
        Threading::{
            GetExitCodeProcess, GetProcessId, WaitForSingleObject, CREATE_NEW_CONSOLE,
            CREATE_NO_WINDOW,
        },
    },
    UI::Shell::{
        FOLDERID_System, ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
        SHELLEXECUTEINFOW,
    },
};

const SCRIPT: &str = include_str!("../../../../../../drivers/windows/wintun/install-owner.ps1");
const MAX_CONFIG: u64 = 1024 * 1024;
const MAX_IMAGE: u64 = 128 * 1024 * 1024;
const EXIT_CHANGED: u32 = 10;
const EXIT_CONFLICT: u32 = 11;
const EXIT_INSTALL: u32 = 12;
const EXIT_OPEN: u32 = 13;
const HELPER_WAIT_MS: u32 = 240_000;
const EXIT_TIMEOUT: u32 = 43;
const EXIT_CANCELLED: u32 = 42;
const INSTALLER_LIMIT: std::time::Duration = std::time::Duration::from_secs(180);

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn read_pinned(path: &Path, max: u64) -> io::Result<(File, Vec<u8>)> {
    if !crate::bounded_input::explicit_file_path(path) {
        return Err(denied());
    }
    for p in path.ancestors() {
        if p.as_os_str().is_empty() {
            break;
        }
        if std::fs::symlink_metadata(p)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(denied());
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if !crate::bounded_input::regular_file(&meta) || meta.len() == 0 || meta.len() > max {
        return Err(denied());
    }
    let mut bytes = Vec::new();
    (&file).take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != meta.len() {
        return Err(denied());
    }
    Ok((file, bytes))
}
fn parse_policy(bytes: &[u8]) -> io::Result<Document> {
    let doc =
        Document::parse(std::str::from_utf8(bytes).map_err(|_| denied())?).map_err(|_| denied())?;
    if doc.anti_dpi.ingress_mode != IngressMode::Tun {
        return Err(denied());
    }
    Ok(doc)
}

#[derive(Clone)]
pub(crate) struct Plan {
    path: PathBuf,
    policy: [u8; 32],
    image: PathBuf,
    image_hash: [u8; 32],
    repair: bool,
}
impl Plan {
    pub(crate) fn prepare(path: &Path) -> io::Result<Self> {
        Self::prepare_operation(path, false)
    }
    pub(crate) fn prepare_repair(path: &Path) -> io::Result<Self> {
        Self::prepare_operation(path, true)
    }
    pub(crate) fn is_repair(&self) -> bool {
        self.repair
    }

    fn prepare_operation(path: &Path, repair: bool) -> io::Result<Self> {
        crate::diag!(
            Info,
            "tun_setup",
            "review_started",
            "repair" = Value::Flag(repair)
        );
        let path = crate::anti_dpi::authority::canonical_config_path(path).map_err(|_| denied())?;
        crate::diag!(Info, "tun_setup", "review_path_verified");
        let (_, bytes) = read_pinned(&path, MAX_CONFIG)?;
        parse_policy(&bytes)?.prepare().map_err(|_| denied())?;
        crate::diag!(Info, "tun_setup", "review_policy_verified");
        let image = std::env::current_exe()?;
        let (_, exe) = read_pinned(&image, MAX_IMAGE)?;
        crate::diag!(Info, "tun_setup", "review_image_verified");
        Ok(Self {
            path,
            policy: hash(&bytes),
            image,
            image_hash: hash(&exe),
            repair,
        })
    }

    pub(crate) fn launch(self) -> Result<String, String> {
        self.launch_with(elevate)
    }

    fn launch_with(
        self,
        run: impl FnOnce(&Path, &str) -> Result<u32, String>,
    ) -> Result<String, String> {
        let (_policy, bytes) = read_pinned(&self.path, MAX_CONFIG).map_err(|_| changed())?;
        let (_image, exe) = read_pinned(&self.image, MAX_IMAGE).map_err(|_| changed())?;
        if hash(&bytes) != self.policy || hash(&exe) != self.image_hash {
            return Err(changed());
        }
        let token = encode_path(&self.path).map_err(|_| changed())?;
        let verb = if self.repair {
            "tun-setup-repair"
        } else {
            "tun-setup"
        };
        let args = format!(
            "anti-dpi {verb} {token} {} {}",
            hex(self.policy),
            hex(self.image_hash)
        );
        let operation = diagnostics::next_id();
        crate::diag!(
            Info,
            "tun_setup",
            "elevation_requested",
            "operation" = Value::Count(operation),
            "repair" = Value::Flag(self.repair)
        );
        let code = match run(&self.image, &args) {
            Ok(code) => code,
            Err(error) => {
                crate::diag!(
                    Warn,
                    "tun_setup",
                    "elevation_failed",
                    "operation" = Value::Count(operation)
                );
                return Err(error);
            }
        };
        crate::diag!(
            Info,
            "tun_setup",
            "helper_exited",
            "operation" = Value::Count(operation),
            "exit_code" = Value::Count(u64::from(code))
        );
        match code {
            0 => Ok("TUN готов. Откройте защищённую панель и нажмите «Подключить».".into()),
            EXIT_CHANGED => Err(changed()),
            EXIT_TIMEOUT => Err("Время установки истекло. Незавершённое состояние сохранено; проверьте установку перед повтором.".into()),
            EXIT_CONFLICT => Err("Установка не начата: обнаружен другой владелец, установка или журнал восстановления.".into()),
            EXIT_OPEN => Err("Установка завершена, но окно TUN не открылось. Выберите «Открыть панель TUN».".into()),
            EXIT_INSTALL => Err("Не удалось подтвердить установленный профиль или службу. Проверьте состояние TUN; Guard не снимался.".into()),
            code if install_status(code).is_some() => Err(format!("{} Журнал: logs рядом с программой.", install_status_message(code).unwrap_or_default())),
            _ => Err("Результат установки не подтверждён. Проверьте состояние TUN.".into()),
        }
    }
}
// A Windows process exit code is a DWORD. Preserve typed Win32 failures
// across UAC without granting ordinary users access to protected logs.
fn install_status(code: u32) -> Option<(u32, Option<u32>)> {
    if (20..=37).contains(&code) {
        return Some((code, None));
    }
    let phase = (code >> 16) & 0xff;
    let os = code & 0xffff;
    if (1..=7).contains(&phase) {
        match code >> 24 {
            0x55 if os != 0 => return Some((37, Some(os))),
            0x56 => return Some((37, None)),
            _ => {}
        }
    }
    (code >> 24 == 0x54 && (20..=37).contains(&phase) && os != 0).then_some((phase, Some(os)))
}

fn install_status_message(code: u32) -> Option<String> {
    let (phase, os) = install_status(code)?;
    if let Some(os) = os {
        crate::diag!(
            Error,
            "tun_setup",
            "helper_native_failure",
            "phase" = Value::Count(u64::from(phase)),
            "os_code" = Value::Count(u64::from(os))
        );
    }
    let repair_step = match code >> 24 {
        0x55 | 0x56 => Some((code >> 16) & 0xff),
        _ => None,
    };
    if let Some(step) = repair_step {
        crate::diag!(
            Error,
            "tun_setup",
            "repair_step_failed",
            "step" = Value::Count(u64::from(step)),
            "category" = Value::Count(u64::from(if os.is_none() { code & 0xffff } else { 0 }))
        );
    }
    let detail = match (phase, os) {
        (37, Some(32 | 33)) => "EXE занят другим процессом. Закройте другие экземпляры Theia и повторите восстановление.",
        (37, Some(5)) => "Windows отказала в замене EXE. Проверьте права и блокировку файла защитным ПО; не отключайте защиту.",
        (37, Some(112)) => "Недостаточно места для атомарного обновления EXE.",
        _ => install_failure_text(phase),
    };
    let step = repair_step.map_or_else(String::new, |step| {
        let name = match step {
            1 => "чтение исходного EXE",
            2 => "защищённая резервная копия",
            3 => "атомарная замена",
            4 => "проверка ACL нового EXE",
            5 => "проверка SHA-256 нового EXE",
            6 => "проверка резервной копии",
            7 => "удаление резервной копии",
            _ => "неизвестный этап",
        };
        format!(" Этап {step}: {name}.")
    });
    Some(match os {
        Some(os) => format!("{detail} Код: {phase}, Windows: {os}.{step}"),
        None => format!("{detail} Код: {phase}.{step}"),
    })
}

fn install_failure_text(code: u32) -> &'static str {
    match code {
        20 => "Не удалось проверить исходные файлы или права установки. Проверьте сохранённую конфигурацию.",
        21 => "Не удалось скачать Wintun. Проверьте доступ к wintun.net и повторите установку.",
        22 => "Контрольная сумма архива Wintun не совпала. Установка отклонена; не используйте неподтверждённый архив.",
        23 => "Не удалось подготовить защищённые файлы. Проверьте свободное место и состояние установки.",
        24 => "Подпись Wintun не подтверждена. Проверьте доверие Windows; не отключайте проверку подписи.",
        25 => "Сбой запуска или проверки установленной конфигурации. Подробности в журнале; исходный профиль не изменяйте.",
        26 => "Не удалось создать или идентифицировать службу Theia Anti-DPI TUN. Повторите восстановление с исходной конфигурацией.",
        27 => "Не удалось настроить SID службы. Повторите восстановление установки.",
        28 => "Не удалось установить ACL службы. Повторите восстановление установки.",
        29 => "Не удалось подтвердить завершение установки. Проверьте состояние и повторите восстановление.",
        30 => "Состояние установки изменилось после подтверждения. Повторите проверку.",
        31 => "Незавершённая установка не подтверждена: маркер, ACL или состав файлов не совпадает.",
        32 => "Установленный профиль не совпал с проверенной копией. Настройки не заменены.",
        33 => "Обнаружен незавершённый сетевой сеанс. Сначала выполните восстановление сети TUN.",
        34 => "Обнаружено состояние DNS ledger предыдущей активации. Требуется восстановление; оно не сброшено.",
        35 => "Установленный драйвер, лицензия или manifest не совпадает с проверенным пакетом.",
        36 => "Существующая служба TUN не соответствует ожидаемой остановленной службе. Она не изменена.",
        37 => "Не удалось подтвердить атомарное обновление EXE. Подробности в журнале; не удаляйте установленные файлы вручную.",
        _ => "Результат установки не подтверждён.",
    }
}
#[derive(Debug)]
struct InstallFailure(u32);
impl std::fmt::Display for InstallFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(install_failure_text(
            install_status(self.0).map_or(self.0, |(phase, _)| phase),
        ))
    }
}
impl std::error::Error for InstallFailure {}

fn changed() -> String {
    "Файл конфигурации или программа изменились. Повторите подтверждение установки.".into()
}

fn encode_path(path: &Path) -> io::Result<String> {
    let s = path.to_str().ok_or_else(denied)?;
    if !crate::bounded_input::explicit_file_path(path)
        || s.len() > 8192
        || s.chars().any(char::is_control)
    {
        return Err(denied());
    }
    Ok(URL_SAFE_NO_PAD.encode(s.as_bytes()))
}
fn decode_path(token: &str) -> io::Result<PathBuf> {
    if token.len() > 11000 {
        return Err(denied());
    }
    let bytes = URL_SAFE_NO_PAD.decode(token).map_err(|_| denied())?;
    let path = PathBuf::from(String::from_utf8(bytes).map_err(|_| denied())?);
    if encode_path(&path)? != token {
        return Err(denied());
    }
    Ok(path)
}
fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}
struct Process(HANDLE);
impl Drop for Process {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}
struct Com;
impl Drop for Com {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}
// SW_HIDE hides the helper console, not the Windows runas consent UI.
fn elevation_request(
    verb: &[u16],
    file: &[u16],
    parameters: &[u16],
    directory: &[u16],
) -> SHELLEXECUTEINFOW {
    const SW_HIDE: i32 = 0;
    SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: parameters.as_ptr(),
        lpDirectory: directory.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    }
}
fn spawn_elevated(image: &Path, args: &str) -> Result<Process, String> {
    let system = windows_mode::known_folder(&FOLDERID_System)
        .map_err(|_| "Не удалось определить системный каталог.".to_owned())?;
    let verb = wide(OsStr::new("runas"));
    let file = wide(image.as_os_str());
    let parameters = wide(OsStr::new(args));
    let directory = wide(system.as_os_str());
    if unsafe { CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32) } < 0 {
        return Err("Не удалось подготовить запрос UAC.".into());
    }
    let _com = Com;
    let mut info = elevation_request(&verb, &file, &parameters, &directory);
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let code = io::Error::last_os_error().raw_os_error();
        crate::diag!(
            Warn,
            "tun_setup",
            "uac_failed",
            "os_code" = Value::Count(u64::from(code.unwrap_or(0) as u32))
        );
        return Err(if code == Some(ERROR_CANCELLED as i32) {
            "Запрос UAC отменён. Операция не запускалась.".into()
        } else {
            "Не удалось получить права администратора.".into()
        });
    }
    let handle = info.hProcess;
    if handle.is_null() {
        return Err("Запуск установки не подтверждён.".into());
    }
    let process = Process(handle);
    // SAFETY: process handle is owned until this scope exits.
    let helper_pid = unsafe { GetProcessId(process.0) };
    crate::diag!(
        Info,
        "tun_setup",
        "helper_spawned",
        "child_pid" = Value::Count(u64::from(helper_pid))
    );
    Ok(process)
}

fn elevate(image: &Path, args: &str) -> Result<u32, String> {
    let process = spawn_elevated(image, args)?;
    // Do not kill an in-flight privileged transaction. A timeout is an
    // unknown result, never permission to repeat setup or remove its Guard.
    if unsafe { WaitForSingleObject(process.0, HELPER_WAIT_MS) } != WAIT_OBJECT_0 {
        return Err(
            "Установка ещё не подтверждена; не запускайте повторно до проверки состояния.".into(),
        );
    }
    let mut exit = 0;
    if unsafe { GetExitCodeProcess(process.0, &mut exit) } == 0 {
        return Err("Результат установки неизвестен.".into());
    }
    Ok(exit)
}

fn setup_allowed(repair: bool) -> io::Result<()> {
    if windows_mode::recovery_pending()? {
        return Err(io::Error::other(InstallFailure(33)));
    }
    let root = installation::root()?;
    match std::fs::symlink_metadata(&root) {
        Err(error) if error.kind() == io::ErrorKind::NotFound && !repair => {}
        Ok(_) if repair => {
            let _directory = installation::protected(&root, true)
                .map_err(|_| io::Error::other(InstallFailure(31)))?;
            let mut marker = installation::protected(&root.join("setup-pending"), false)
                .map_err(|_| io::Error::other(InstallFailure(31)))?;
            let mut bytes = Vec::new();
            (&mut marker).take(65).read_to_end(&mut bytes)?;
            if bytes != super::installation::SETUP_PENDING_MARKER {
                return Err(io::Error::other(InstallFailure(31)));
            }
            // The installer independently compares every component and
            // verifies any existing service before touching its metadata.
            return Ok(());
        }
        _ => return Err(denied()),
    }
    match ServiceHandle::open_for_status() {
        Err(error) if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => Ok(()),
        _ => Err(denied()),
    }
}

// The fixed loader reads the embedded script as the first line of the
// private stdin pipe. No script or user data is placed on the command line,
// in a temporary file, or in a user-writable environment variable.
const INSTALLER_LOADER: &str = r#"
$ErrorActionPreference = 'Stop'
try {
    $env:PSModulePath = $PSHOME + '\Modules'
    $source = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadLine()))
    $params = @{
        TheiaExe = $env:THEIA_SETUP_EXE
        TheiaSha256 = $env:THEIA_SETUP_EXE_SHA
        ExpectedRoot = $env:THEIA_SETUP_ROOT
        ConfigSha256 = $env:THEIA_SETUP_CONFIG_SHA
        ConfigBytes = [Convert]::FromBase64String([Console]::In.ReadLine())
        DownloadWintun = $true
        RepairOnly = ($env:THEIA_SETUP_REPAIR -eq '1')
        DeferFinalize = $true
        NativeReplace = $true
        ConfirmInstall = $true
        Confirm = $false
    }
    if ($env:THEIA_SETUP_SITE_SHA) {
        $params.GeoSiteSha256 = $env:THEIA_SETUP_SITE_SHA
        $params.GeoIpSha256 = $env:THEIA_SETUP_IP_SHA
        $params.GeoSiteBytes = [Convert]::FromBase64String([Console]::In.ReadLine())
        $params.GeoIpBytes = [Convert]::FromBase64String([Console]::In.ReadLine())
    }
    & ([ScriptBlock]::Create($source)) @params
    exit 0
} catch {
    $code = $_.Exception.Data['TheiaSetupExit']
    if ($code -is [int] -and $code -ge 20 -and $code -le 37) {
        $hr = $_.Exception.Data['TheiaSetupHResult']
        $step = $_.Exception.Data['TheiaSetupRepairStep']
        $native = $_.Exception.Data['TheiaSetupWin32']
        if ($code -eq 37 -and $step -is [int] -and $step -ge 1 -and $step -le 7) {
            if ($native -is [int] -and $native -gt 0 -and $native -le 65535) {
                exit (0x55000000 -bor ($step -shl 16) -bor $native)
            }
            if ($hr -is [int] -and ($hr -shr 16) -eq -32761 -and ($hr -band 65535) -ne 0) {
                exit (0x55000000 -bor ($step -shl 16) -bor ($hr -band 65535))
            }
            $category = [int]$_.Exception.Data['TheiaSetupCategory']
            exit (0x56000000 -bor ($step -shl 16) -bor ($category -band 65535))
        }
        if ($hr -is [int] -and ($hr -shr 16) -eq -32761 -and ($hr -band 65535) -ne 0) {
            # Tagged Win32 error: phase in bits 16..23 and OS code in low 16.
            exit (0x54000000 -bor ($code -shl 16) -bor ($hr -band 65535))
        }
        exit $code
    }
    exit 20
}
"#;
const MAX_ENCODED_COMMAND: usize = 28000;

fn encoded_script() -> String {
    STANDARD.encode(
        INSTALLER_LOADER
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    )
}

// The PowerShell child can emit arbitrary native output. Retain only the
// small typed protocol, never forward raw stdout/stderr to the trace.
#[derive(Debug, PartialEq, Eq)]
enum SetupTrace {
    Phase(u32),
    RepairStep(u32),
    AclFailure(u32, u32),
    Native(u32, i32),
    Failure(u32, u32, i32, u32),
}

fn setup_trace(line: &str) -> Option<SetupTrace> {
    let mut fields = line.split_ascii_whitespace();
    let tag = fields.next()?;
    let phase: u32 = fields.next()?.parse().ok()?;
    if tag == "THEIA_SETUP_REPAIR_STEP" {
        return ((1..=7).contains(&phase) && fields.next().is_none())
            .then_some(SetupTrace::RepairStep(phase));
    }
    if !(20..=37).contains(&phase) {
        return None;
    }
    let event = match tag {
        "THEIA_SETUP_PHASE" => SetupTrace::Phase(phase),
        "THEIA_SETUP_NATIVE" => SetupTrace::Native(phase, fields.next()?.parse().ok()?),
        "THEIA_SETUP_ACL_FAILURE" => {
            let component = fields.next()?.parse().ok()?;
            if component > 10 {
                return None;
            }
            SetupTrace::AclFailure(phase, component)
        }
        "THEIA_SETUP_ERROR" => SetupTrace::Failure(
            phase,
            fields.next()?.parse().ok()?,
            fields.next()?.parse().ok()?,
            fields.next()?.parse().ok()?,
        ),
        _ => return None,
    };
    fields.next().is_none().then_some(event)
}

fn record_setup_trace(output: &[u8]) {
    for line in output.split(|byte| *byte == b'\n') {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        match setup_trace(line) {
            Some(SetupTrace::Phase(phase)) => {
                crate::diag!(
                    Info,
                    "tun_setup",
                    "installer_phase",
                    "phase" = Value::Count(u64::from(phase))
                );
            }
            Some(SetupTrace::RepairStep(step)) => {
                crate::diag!(
                    Info,
                    "tun_setup",
                    "repair_step",
                    "step" = Value::Count(u64::from(step))
                );
            }
            Some(SetupTrace::AclFailure(phase, component)) => {
                let name = match component {
                    1 => "installation-root",
                    2 => "theia-exe",
                    3 => "policy",
                    4 => "wintun",
                    5 => "license",
                    6 => "setup-marker",
                    7 => "manifest",
                    8 => "ledger",
                    9 => "geodata",
                    10 => "backup-exe",
                    _ => "other-protected-entry",
                };
                crate::diag!(
                    Error,
                    "tun_setup",
                    "installer_acl_mismatch",
                    "phase" = Value::Count(u64::from(phase)),
                    "entry" = Value::Label(name)
                );
            }
            Some(SetupTrace::Native(phase, code)) => {
                crate::diag!(
                    Info,
                    "tun_setup",
                    "native_exit",
                    "phase" = Value::Count(u64::from(phase)),
                    "exit_code" = Value::Count(u64::from(code as u32))
                );
            }
            Some(SetupTrace::Failure(phase, category, hresult, line)) => {
                crate::diag!(
                    Error,
                    "tun_setup",
                    "installer_exception",
                    "phase" = Value::Count(u64::from(phase)),
                    "category" = Value::Count(u64::from(category)),
                    "hresult" = Value::Count(u64::from(hresult as u32)),
                    "script_line" = Value::Count(u64::from(line))
                );
            }
            None => {}
        }
    }
}

// The embedded child may request one native rename only after checking
// the pending transaction and writing a protected backup. Paths are derived
// from the fixed Program Files root, never supplied by a caller.
fn swap_request(line: &[u8]) -> Option<(&str, [u8; 32], [u8; 32])> {
    let mut fields = std::str::from_utf8(line).ok()?.split_ascii_whitespace();
    if fields.next()? != "THEIA_SETUP_SWAP" {
        return None;
    }
    let stage = fields.next()?;
    if stage.len() != 32
        || !stage
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let old = digest(fields.next()?)?;
    let new = digest(fields.next()?)?;
    fields.next().is_none().then_some((stage, old, new))
}

fn protected_image_hash(path: &Path) -> io::Result<[u8; 32]> {
    let file = staging::protected_file(path)?;
    let len = file.metadata()?.len();
    if len == 0 || len > MAX_IMAGE {
        return Err(denied());
    }
    let mut bytes = Vec::new();
    (&file).take(MAX_IMAGE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != len {
        return Err(denied());
    }
    Ok(hash(&bytes))
}

fn atomic_image_rename(source: &Path, destination: &Path) -> io::Result<()> {
    rename_component(source, destination, true)
}

fn rename_component(source: &Path, destination: &Path, replace: bool) -> io::Result<()> {
    let source: Vec<u16> = source.as_os_str().encode_wide().chain([0]).collect();
    let destination: Vec<u16> = destination.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: NUL-terminated paths live throughout the call. No COPY_ALLOWED:
    // replacement must be a same-volume native rename.
    if unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_WRITE_THROUGH
                | if replace {
                    MOVEFILE_REPLACE_EXISTING
                } else {
                    0
                },
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn native_swap(stage: &str, old: [u8; 32], new: [u8; 32], expected: [u8; 32]) -> io::Result<()> {
    if new != expected || old == new {
        return Err(denied());
    }
    setup_allowed(true)?;
    let root = installation::root()?;
    let stage_id = stage;
    let stage = root.parent().ok_or_else(denied)?.join(format!(
        "{}.setup-{stage_id}",
        crate::windows_paths::MACHINE_DIR
    ));
    let _root = installation::protected(&root, true)?;
    let _stage = installation::protected(&stage, true)?;
    staging::verify_swap_marker(&root, &stage, stage_id)?;
    staging::verify_swap_record(&stage, old, new)?;
    let ledger = root.join("ledger");
    let _ledger = installation::protected(&ledger, true)?;
    if std::fs::read_dir(&ledger)?.next().is_some() {
        return Err(denied());
    }
    let source = stage.join(INSTALLED_CLIENT_EXE);
    let destination = root.join(INSTALLED_CLIENT_EXE);
    let backup = stage.join(PREVIOUS_CLIENT_EXE);
    if protected_image_hash(&source)? != new
        || protected_image_hash(&destination)? != old
        || protected_image_hash(&backup)? != old
        || windows_mode::recovery_pending()?
    {
        return Err(denied());
    }
    // Hash handles are closed before rename. Both directories retain verified
    // administrator-only ACLs; the calling thread retains the machine lease.
    atomic_image_rename(&source, &destination)
}

#[derive(Default)]
struct RepairEvidence {
    phase: u32,
    step: u32,
    category: u32,
    os: Option<u32>,
    native_failure: Option<(u32, u32)>,
}

impl RepairEvidence {
    fn observe(&mut self, line: &[u8]) {
        match std::str::from_utf8(line).ok().and_then(setup_trace) {
            Some(SetupTrace::Phase(phase)) => {
                self.phase = phase;
                self.native_failure = None;
            }
            Some(SetupTrace::Native(phase, code))
                if phase == self.phase && (1..=65535).contains(&code) =>
            {
                self.native_failure = Some((phase, code as u32));
            }
            Some(SetupTrace::RepairStep(step)) if self.phase == 37 => {
                self.step = step;
                self.category = 0;
                self.os = None;
            }
            Some(SetupTrace::Failure(37, category, hresult, _)) => {
                self.category = category;
                let hr = hresult as u32;
                if self.os.is_none() && hr >> 16 == 0x8007 && hr & 0xffff != 0 {
                    self.os = Some(hr & 0xffff);
                }
            }
            _ => {}
        }
    }

    fn refine_exit(&self, code: u32) -> u32 {
        if let Some((phase, native)) = self.native_failure {
            if code == phase && (25..=28).contains(&phase) {
                return 0x54000000 | (phase << 16) | native;
            }
        }
        if install_status(code).is_none_or(|(phase, _)| phase != 37)
            || !(1..=7).contains(&self.step)
            || matches!(code >> 24, 0x55 | 0x56)
        {
            return code;
        }
        match self
            .os
            .or_else(|| install_status(code).and_then(|(_, os)| os))
        {
            Some(os) => 0x55000000 | (self.step << 16) | os,
            None => 0x56000000 | (self.step << 16) | (self.category & 0xffff),
        }
    }
}

fn read_installer_output(
    mut stdout: impl Read,
    input_receiver: std::sync::mpsc::Receiver<impl Write>,
    mut swap: impl FnMut(&str, [u8; 32], [u8; 32]) -> io::Result<()>,
    mut progress: impl FnMut(u32),
) -> RepairEvidence {
    let mut evidence = RepairEvidence::default();
    let mut swap_attempted = false;
    let mut chunk = [0u8; 4096];
    let mut line = Vec::with_capacity(256);
    let mut oversized = false;
    loop {
        let count = match stdout.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => count,
            Err(_) => {
                crate::diag!(Warn, "tun_setup", "installer_trace_read_failed");
                break;
            }
        };
        for &byte in &chunk[..count] {
            if byte == b'\n' {
                if !oversized && line.starts_with(b"THEIA_SETUP_SWAP") {
                    if !swap_attempted {
                        swap_attempted = true;
                        if let Ok(mut input) = input_receiver.recv() {
                            // Initial script and data writes must have
                            // completed before any mutation is allowed.
                            let result = if evidence.phase == 37 && evidence.step == 3 {
                                swap_request(&line)
                                    .ok_or_else(denied)
                                    .and_then(|(stage, old, new)| swap(stage, old, new))
                            } else {
                                Err(denied())
                            };
                            let code = result.err().map_or(0, |error| {
                                error
                                    .raw_os_error()
                                    .filter(|code| (1..=65535).contains(code))
                                    .unwrap_or(-1)
                            });
                            evidence.os = u32::try_from(code).ok().filter(|code| *code != 0);
                            crate::diag!(
                                Info,
                                "tun_setup",
                                "native_image_swap",
                                "os_code" = Value::Count(u64::from(code as u32))
                            );
                            let _ = writeln!(input, "THEIA_SETUP_SWAP_RESULT {code}");
                            let _ = input.flush();
                        }
                        // The response closes stdin; duplicate requests
                        // cannot authorize another mutation and read EOF.
                    }
                } else if !oversized {
                    if let Some(SetupTrace::Phase(phase)) =
                        std::str::from_utf8(&line).ok().and_then(setup_trace)
                    {
                        progress(phase);
                    }
                    evidence.observe(&line);
                    record_setup_trace(&line);
                } else if line.starts_with(b"THEIA_SETUP_SWAP") && !swap_attempted {
                    swap_attempted = true;
                    // Reject oversized requests and close stdin, never
                    // leave the child waiting for an ignored request.
                    if let Ok(input) = input_receiver.recv() {
                        drop(input);
                    }
                }
                line.clear();
                oversized = false;
            } else if line.len() < 256 {
                line.push(byte);
            } else {
                oversized = true;
            }
        }
    }
    if !oversized {
        evidence.observe(&line);
        record_setup_trace(&line);
    }
    evidence
}

fn install(
    image: &Path,
    image_hash: [u8; 32],
    mut doc: Document,
    repair: bool,
    progress: Option<Arc<AtomicU32>>,
    cancelled: Option<Arc<AtomicBool>>,
) -> io::Result<()> {
    let root = installation::root()?;
    let pair = if let Some(data) = &mut doc.anti_dpi.geodata {
        let pair = geodata::Store::new(PathBuf::from(&data.directory))
            .and_then(|store| store.load_pinned(&data.manifest, &doc.anti_dpi.rules))
            .map_err(|_| denied())?;
        if repair {
            let expected = root.join("geodata");
            let _directory = installation::protected(&expected, true)?;
            if std::fs::canonicalize(&data.directory)? != std::fs::canonicalize(&expected)? {
                return Err(io::Error::other(InstallFailure(32)));
            }
        } else {
            data.directory = root.join("geodata").to_str().ok_or_else(denied)?.to_owned();
        }
        Some(pair)
    } else {
        None
    };
    let config = if repair {
        // A pending installation owns its original profile. Do not require
        // the download directory to retain the old version or exact TOML.
        let mut original = installation::protected(&root.join("anti-dpi.toml"), false)?;
        let mut bytes = Vec::new();
        (&mut original)
            .take(MAX_CONFIG + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_CONFIG || parse_policy(&bytes)? != doc {
            return Err(denied());
        }
        String::from_utf8(bytes).map_err(|_| denied())?
    } else {
        doc.to_toml().map_err(|_| denied())?
    };
    let system = windows_mode::known_folder(&FOLDERID_System)?;
    let windows = system.parent().ok_or_else(denied)?;
    let powershell = system
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    let encoded = encoded_script();
    if encoded.len() >= MAX_ENCODED_COMMAND {
        return Err(denied());
    }
    let modules = powershell.parent().ok_or_else(denied)?.join("Modules");
    let mut command = Command::new(powershell);
    command
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
            &encoded,
        ])
        .current_dir(&system)
        .env_clear()
        .env("SystemRoot", windows)
        .env("windir", windows)
        .env("PATH", &system)
        .env("PROCESSOR_ARCHITECTURE", "AMD64")
        .env("ProgramFiles", root.parent().ok_or_else(denied)?)
        .env("THEIA_SETUP_ROOT", &root)
        .env("THEIA_SETUP_OWNER_PID", std::process::id().to_string())
        .env("THEIA_SETUP_REPAIR", if repair { "1" } else { "0" })
        .env("PSModulePath", modules)
        .env("TEMP", windows.join("Temp"))
        .env("TMP", windows.join("Temp"))
        .env("THEIA_SETUP_EXE", image)
        .env("THEIA_SETUP_EXE_SHA", hex(image_hash))
        .env("THEIA_SETUP_CONFIG_SHA", hex(hash(config.as_bytes())))
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // The validator inherits only this verified protected trace path.
    // If it is unavailable, do not fall back to a user-writable directory.
    match super::protected_trace_directory() {
        Ok(path) => {
            command.env("THEIA_TRACE_DIR", path);
        }
        Err(_) => {
            command.env("THEIA_TRACE_OFF", "1");
        }
    }
    if let Some(pair) = &pair {
        command
            .env("THEIA_SETUP_SITE_SHA", hex(pair.manifest().geosite_sha256))
            .env("THEIA_SETUP_IP_SHA", hex(pair.manifest().geoip_sha256));
    }
    crate::diag!(
        Info,
        "tun_setup",
        "installer_spawn",
        "repair" = Value::Flag(repair)
    );
    if cancelled
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Acquire))
    {
        return Err(io::Error::other(InstallFailure(EXIT_CANCELLED)));
    }
    let job = job::InstallerJob::new()?;
    let mut child = command.spawn()?;
    // The fixed loader cannot execute the installer until it receives stdin.
    // Attach before sending any script or policy; refuse uncontained execution.
    if let Err(error) = job.attach(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    let deadline = std::time::Instant::now() + INSTALLER_LIMIT;
    crate::diag!(
        Info,
        "tun_setup",
        "installer_spawned",
        "child_pid" = Value::Count(u64::from(child.id()))
    );
    let stdout = child.stdout.take().ok_or_else(denied)?;
    // Drain concurrently with the input pipe, with bounded memory. Process
    // complete lines as they arrive so a later installer crash keeps evidence.
    // Keep the private stdin open until the single swap request. A channel
    // hands ownership to the reader only after all initial inputs were sent.
    let (input_sender, input_receiver) = std::sync::mpsc::sync_channel(1);
    let swap_cancelled = cancelled.clone();
    let reader = std::thread::spawn(move || {
        read_installer_output(
            stdout,
            input_receiver,
            |stage, old, new| {
                if !repair
                    || std::time::Instant::now() >= deadline
                    || swap_cancelled
                        .as_ref()
                        .is_some_and(|flag| flag.load(Ordering::Acquire))
                {
                    return Err(denied());
                }
                native_swap(stage, old, new, image_hash)
            },
            |phase| {
                if let Some(progress) = &progress {
                    progress.store(phase, Ordering::Release);
                }
            },
        )
    });
    let mut input = child.stdin.take().ok_or_else(denied)?;
    let writer = std::thread::spawn(move || -> io::Result<()> {
        writeln!(input, "{}", STANDARD.encode(SCRIPT.as_bytes()))?;
        writeln!(input, "{}", STANDARD.encode(config.as_bytes()))?;
        if let Some(pair) = &pair {
            writeln!(input, "{}", STANDARD.encode(pair.geosite()))?;
            writeln!(input, "{}", STANDARD.encode(pair.geoip()))?;
        }
        // A child that exits without requesting a swap needs no response.
        let _ = input_sender.send(input);
        Ok(())
    });
    // Supervise independently of both pipes, including a blocked initial write.
    let status = job.wait(&mut child, deadline, || {
        cancelled
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    });
    let written = writer.join().unwrap_or_else(|_| Err(denied()));
    let evidence = reader.join().unwrap_or_else(|_| {
        crate::diag!(Warn, "tun_setup", "installer_trace_reader_failed");
        RepairEvidence::default()
    });
    let status = status.map_err(|error| {
        if error.kind() == io::ErrorKind::TimedOut {
            io::Error::other(InstallFailure(EXIT_TIMEOUT))
        } else if error.kind() == io::ErrorKind::Interrupted {
            io::Error::other(InstallFailure(EXIT_CANCELLED))
        } else {
            error
        }
    })?;
    crate::diag!(
        Info,
        "tun_setup",
        "installer_exit",
        "success" = Value::Flag(status.success()),
        "exit_code" = Value::Count(u64::from(status.code().unwrap_or(-1) as u32))
    );
    if !status.success() {
        let code = status
            .code()
            .and_then(|code| u32::try_from(code).ok())
            .map(|code| evidence.refine_exit(code))
            .filter(|code| install_status(*code).is_some());
        return Err(code.map_or_else(denied, |code| io::Error::other(InstallFailure(code))));
    }
    written?;
    if cancelled
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Acquire))
    {
        return Err(io::Error::other(InstallFailure(EXIT_CANCELLED)));
    }
    crate::diag!(Info, "tun_setup", "native_readback_started");
    verify_installed(Some(image_hash)).map_err(|_| io::Error::other(InstallFailure(29)))?;
    crate::diag!(Info, "tun_setup", "native_readback_completed");
    if windows_mode::recovery_pending()?
        || ServiceHandle::open_for_status()?.status()?.dwCurrentState != SERVICE_STOPPED
    {
        return Err(denied());
    }
    // Both child pipes have drained and SCM readback succeeded. Remove
    // our exact transaction identity before publishing setup completion.
    staging::finalize_owner_marker(&root, child.id())?;
    // Remove only the pinned setup marker, never the machine recovery
    // journal. The caller still holds the exclusive machine mode lease.
    let marker = root.join("setup-pending");
    {
        let mut file = installation::protected(&marker, false)?;
        let mut bytes = Vec::new();
        (&mut file).take(65).read_to_end(&mut bytes)?;
        if bytes != super::installation::SETUP_PENDING_MARKER {
            return Err(denied());
        }
    }
    std::fs::remove_file(marker)?;
    installation::layout_at(&root).map_err(|_| denied())?;
    // Only successful installed readback may retire a pinned repair backup.
    staging::cleanup_orphans(&root, Some((image_hash, child.id())));
    Ok(())
}

fn verify_installed(image_hash: Option<[u8; 32]>) -> io::Result<(PathBuf, PathBuf)> {
    verify_installed_layout(image_hash, false)
}

fn verify_installed_layout(
    image_hash: Option<[u8; 32]>,
    maintenance: bool,
) -> io::Result<(PathBuf, PathBuf)> {
    fn stage<T>(name: &'static str, work: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        diagnostics::io_stage("tun_setup_readback", name, work)
    }
    let root = stage("root", installation::root)?;
    stage("layout", || {
        if maintenance {
            installation::layout_for_update(&root).map_err(|_| denied())
        } else if image_hash.is_some() {
            installation::layout_for_setup(&root).map_err(|_| denied())
        } else {
            installation::layout_at(&root).map_err(|_| denied())
        }
    })?;
    let image = root.join(INSTALLED_CLIENT_EXE);
    let policy = verify_package(&root, &image, &root.join("wintun.dll"), image_hash)?;
    stage("scm", ServiceHandle::open_for_status)?;
    Ok((image, policy))
}

// Offline package verification is independent of SCM registration. All
// callers use fixed protected paths; the retirement marker gates runtime.
fn verify_package(
    root: &Path,
    image: &Path,
    driver: &Path,
    image_hash: Option<[u8; 32]>,
) -> io::Result<PathBuf> {
    fn stage<T>(name: &'static str, work: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        diagnostics::io_stage("tun_setup_readback", name, work)
    }
    let _directory = stage("root_acl", || installation::protected(root, true))?;
    let mut file = stage("image_acl", || staging::protected_file(image))?;
    stage("image_digest", || {
        let mut bytes = Vec::new();
        (&mut file).take(MAX_IMAGE + 1).read_to_end(&mut bytes)?;
        if bytes.is_empty()
            || bytes.len() as u64 > MAX_IMAGE
            || image_hash.is_some_and(|expected| hash(&bytes) != expected)
        {
            return Err(denied());
        }
        Ok(())
    })?;
    let mut dll = stage("driver_acl", || staging::protected_file(driver))?;
    let mut manifest = stage("manifest_acl", || {
        installation::protected(&root.join("install.toml"), false)
    })?;
    let manifest = stage("manifest", || {
        let mut text = String::new();
        (&mut manifest).take(4097).read_to_string(&mut text)?;
        if text.len() > 4096 {
            return Err(denied());
        }
        installation::parse_manifest(&text)
    })?;
    stage("driver_digest", || {
        let mut dll_bytes = Vec::new();
        (&mut dll)
            .take(16 * 1024 * 1024 + 1)
            .read_to_end(&mut dll_bytes)?;
        if !(4096..=16 * 1024 * 1024).contains(&dll_bytes.len()) || hash(&dll_bytes) != manifest.0 {
            return Err(denied());
        }
        Ok(())
    })?;
    let _ledger = stage("ledger_acl", || {
        installation::protected(&root.join("ledger"), true)
    })?;
    let policy = root.join("anti-dpi.toml");
    let _policy = stage("policy_acl", || installation::protected(&policy, false))?;
    let doc = stage("policy_parse", || {
        Document::read(&policy).map_err(|_| denied())
    })?;
    if let Some(data) = &doc.anti_dpi.geodata {
        let expected = root.join("geodata");
        let _dir = stage("geodata_acl", || installation::protected(&expected, true))?;
        stage("geodata_path", || {
            if std::fs::canonicalize(&data.directory)? != std::fs::canonicalize(&expected)? {
                return Err(denied());
            }
            Ok(())
        })?;
        let _site = stage("geosite_acl", || {
            installation::protected(
                &expected.join(format!("{}-geosite.dat", hex(data.manifest.geosite_sha256))),
                false,
            )
        })?;
        let _ip = stage("geoip_acl", || {
            installation::protected(
                &expected.join(format!(
                    "{}-geoip-lite.dat",
                    hex(data.manifest.geoip_sha256)
                )),
                false,
            )
        })?;
    }
    stage("policy_candidate", || {
        crate::anti_dpi::authority::Candidate::read(&policy).map_err(|_| denied())
    })?;
    Ok(policy)
}

fn open_panel() -> io::Result<()> {
    let (image, policy) = verify_installed(None)?;
    Command::new(image)
        .args(["anti-dpi", "tui", "--config"])
        .arg(policy)
        .current_dir(windows_mode::known_folder(&FOLDERID_System)?)
        .creation_flags(CREATE_NEW_CONSOLE)
        .spawn()?;
    Ok(())
}
pub(crate) fn first_publication(path: &Path) -> bool {
    installation::setup_policy(path).is_ok()
        && matches!(windows_mode::recovery_pending(), Ok(false))
        && crate::anti_dpi::authority::tun_floor_absent(path).unwrap_or(false)
        && installation::root()
            .and_then(|root| std::fs::read_dir(root.join("ledger")))
            .is_ok_and(|mut entries| entries.next().is_none())
}

// Only exact private helper forms are accepted by main, before CLI/runtime
// startup. No installer path, URL, shell code or destination is accepted.
pub fn dispatch(args: &[String]) -> u32 {
    super::init_diagnostics();
    let started = std::time::Instant::now();
    crate::diag!(
        Info,
        "tun_setup",
        "elevated_helper_started",
        "repair" = Value::Flag(args.first().is_some_and(|verb| verb == "tun-setup-repair"))
    );
    let code = dispatch_inner(args, None, None);
    crate::diag!(
        Info,
        "tun_setup",
        "elevated_helper_finished",
        "exit_code" = Value::Count(u64::from(code)),
        "duration_ms" = Value::Count(started.elapsed().as_millis() as u64)
    );
    diagnostics::flush();
    code
}

fn dispatch_inner(
    args: &[String],
    progress: Option<Arc<AtomicU32>>,
    cancelled: Option<Arc<AtomicBool>>,
) -> u32 {
    if args.first().is_some_and(|verb| verb == "tun-ui-session") {
        return broker::dispatch(&args[1..]);
    }
    if args == ["tun-setup-scm-security"] {
        return match ServiceHandle::finalize_setup_security() {
            Ok(()) => 0,
            Err(error) => {
                crate::diag!(
                    Error,
                    "tun_setup",
                    "scm_security_finalize_failed",
                    "os_code" = Value::Count(u64::from(error.raw_os_error().unwrap_or(0) as u32))
                );
                28
            }
        };
    }
    let image = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return EXIT_CHANGED,
    };
    let (_pin, bytes) = match read_pinned(&image, MAX_IMAGE) {
        Ok(v) => v,
        Err(_) => return EXIT_CHANGED,
    };
    let actual = hash(&bytes);
    match args {
        [verb, operation] if verb == "tun-maintenance-preview" => {
            if crate::windows_paths::reject_machine_path(&image).is_err() {
                return EXIT_CHANGED;
            }
            maintenance::dispatch(operation, None, actual, &bytes)
        }
        [verb, operation, confirmation] if verb == "tun-maintenance-commit" => {
            if crate::windows_paths::reject_machine_path(&image).is_err() {
                return EXIT_CHANGED;
            }
            let Some(pin) = digest(confirmation) else {
                return EXIT_CHANGED;
            };
            maintenance::dispatch(operation, Some(pin), actual, &bytes)
        }
        [verb, expected] if verb == "tun-setup-open" && digest(expected) == Some(actual) => {
            if open_panel().is_ok() {
                0
            } else {
                EXIT_OPEN
            }
        }
        [verb, path, expected, exe]
            if (verb == "tun-setup" || verb == "tun-setup-repair")
                && digest(exe) == Some(actual) =>
        {
            let repair = verb == "tun-setup-repair";
            let Ok(path) = decode_path(path) else {
                return EXIT_CHANGED;
            };
            let Ok((_policy_pin, policy)) = read_pinned(&path, MAX_CONFIG) else {
                return EXIT_CHANGED;
            };
            if digest(expected) != Some(hash(&policy)) {
                return EXIT_CHANGED;
            }
            let Ok(doc) = parse_policy(&policy) else {
                crate::diag!(Error, "tun_setup", "helper_policy_invalid");
                return EXIT_CHANGED;
            };
            crate::diag!(Info, "tun_setup", "helper_policy_verified");
            // Exclusive lease prevents cooperating Proxy/TUN activation
            // until setup is fully published. Do not clear existing intent.
            let Ok(_lease) = windows_mode::ModeLease::machine() else {
                return EXIT_CONFLICT;
            };
            if let Err(error) = setup_allowed(repair) {
                crate::diag!(Warn, "tun_setup", "setup_conflict");
                return error
                    .get_ref()
                    .and_then(|source| source.downcast_ref::<InstallFailure>())
                    .map_or(EXIT_CONFLICT, |failure| failure.0);
            }
            crate::diag!(Info, "tun_setup", "setup_admitted");
            let root = match installation::root() {
                Ok(root) => root,
                Err(_) => return EXIT_INSTALL,
            };
            if repair && staging::clear_published_marker(&root).is_err() {
                return 31;
            }
            // Only native transactions with an exact owner marker and no
            // surviving owner/child process may be cleaned. Foreign and
            // backup-containing stages remain untouched.
            staging::cleanup_orphans(&root, None);
            let doc = if repair {
                let original = (|| -> io::Result<Document> {
                    let mut file = installation::protected(&root.join("anti-dpi.toml"), false)?;
                    let mut bytes = Vec::new();
                    (&mut file).take(MAX_CONFIG + 1).read_to_end(&mut bytes)?;
                    if bytes.len() as u64 > MAX_CONFIG {
                        return Err(denied());
                    }
                    let doc = parse_policy(&bytes)?;
                    if let Some(data) = &doc.anti_dpi.geodata {
                        let expected = root.join("geodata");
                        let _directory = installation::protected(&expected, true)?;
                        if std::fs::canonicalize(&data.directory)?
                            != std::fs::canonicalize(&expected)?
                        {
                            return Err(io::Error::other(InstallFailure(32)));
                        }
                        let _site = installation::protected(
                            &expected
                                .join(format!("{}-geosite.dat", hex(data.manifest.geosite_sha256))),
                            false,
                        )?;
                        let _ip = installation::protected(
                            &expected.join(format!(
                                "{}-geoip-lite.dat",
                                hex(data.manifest.geoip_sha256)
                            )),
                            false,
                        )?;
                    }
                    doc.prepare().map_err(|_| denied())?;
                    Ok(doc)
                })();
                match original {
                    Ok(doc) => doc,
                    Err(_) => {
                        crate::diag!(Error, "tun_setup", "repair_original_policy_invalid");
                        return EXIT_INSTALL;
                    }
                }
            } else {
                doc
            };
            if let Err(error) = install(&image, actual, doc, repair, progress, cancelled) {
                crate::diag!(
                    Error,
                    "tun_setup",
                    "install_failed",
                    "os_code" = Value::Count(u64::from(error.raw_os_error().unwrap_or(0) as u32))
                );
                return error
                    .get_ref()
                    .and_then(|source| source.downcast_ref::<InstallFailure>())
                    .map_or(EXIT_INSTALL, |failure| failure.0);
            }
            if !matches!(windows_mode::recovery_pending(), Ok(false)) {
                return EXIT_CONFLICT;
            }
            if !matches!(ServiceHandle::open_for_status().and_then(|s| s.status()), Ok(s) if s.dwCurrentState == SERVICE_STOPPED)
            {
                return EXIT_INSTALL;
            }
            // No implicit second elevated TUI. Keep setup separate from
            // publication, connection and the legacy explicit open action.
            0
        }
        _ => EXIT_CHANGED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn elevated_helper_request_hides_console_and_keeps_runas_process_handle() {
        let verb = wide(OsStr::new("runas"));
        let image = wide(OsStr::new("theia-client.exe"));
        let args = wide(OsStr::new("anti-dpi tun-ui-session"));
        let directory = wide(OsStr::new(r"C:\Windows\System32"));
        let request = elevation_request(&verb, &image, &args, &directory);
        assert_eq!(request.nShow, 0);
        assert_eq!(request.fMask, SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC);
        assert_eq!(request.lpVerb, verb.as_ptr());
        assert_eq!(request.lpFile, image.as_ptr());
        assert_eq!(request.lpParameters, args.as_ptr());
        assert_eq!(request.lpDirectory, directory.as_ptr());
    }
    #[test]
    fn path_tokens_round_trip_without_shell_metacharacters() {
        let p = PathBuf::from(r"C:\Users\Имя & test\anti-dpi.toml");
        let token = encode_path(&p).unwrap();
        assert!(token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert_eq!(decode_path(&token).unwrap(), p);
        assert!(decode_path("..").is_err());
        assert!(encode_path(Path::new("relative.toml")).is_err());
    }
    #[test]
    fn changed_confirmation_never_calls_elevation() {
        let root = std::env::temp_dir().join(format!("theia-tun-setup-pin-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let root = Scratch(root);
        let path = root.0.join("anti-dpi.toml");
        let image = root.0.join(INSTALLED_CLIENT_EXE);
        std::fs::write(&path, b"reviewed").unwrap();
        std::fs::write(&image, b"reviewed image").unwrap();
        let plan = Plan {
            path: path.clone(),
            policy: hash(b"reviewed"),
            image: image.clone(),
            image_hash: hash(b"reviewed image"),
            repair: false,
        };
        let cancelled = plan.clone().launch_with(|_, args| {
            assert!(args.starts_with("anti-dpi tun-setup "));
            Err("UAC cancelled".into())
        });
        assert_eq!(cancelled.unwrap_err(), "UAC cancelled");
        let mut repair = plan.clone();
        repair.repair = true;
        let result = repair.launch_with(|_, args| {
            assert!(args.starts_with("anti-dpi tun-setup-repair "));
            Ok(28)
        });
        assert!(result.unwrap_err().contains("ACL"));
        std::fs::write(&path, b"changed").unwrap();
        assert!(plan
            .clone()
            .launch_with(|_, _| panic!("changed policy elevated"))
            .is_err());
        std::fs::write(&path, b"reviewed").unwrap();
        std::fs::write(&image, b"changed image").unwrap();
        assert!(plan
            .launch_with(|_, _| panic!("changed image elevated"))
            .is_err());
    }

    #[test]
    fn installer_trace_accepts_only_typed_fields() {
        assert_eq!(
            setup_trace("THEIA_SETUP_ACL_FAILURE 31 2"),
            Some(SetupTrace::AclFailure(31, 2))
        );
        assert_eq!(setup_trace("THEIA_SETUP_ACL_FAILURE 31 11"), None);
        assert_eq!(setup_trace("THEIA_SETUP_ACL_FAILURE 31 secret-path"), None);
        assert_eq!(
            setup_trace("THEIA_SETUP_PHASE 25"),
            Some(SetupTrace::Phase(25))
        );
        assert_eq!(
            setup_trace("THEIA_SETUP_NATIVE 25 -1"),
            Some(SetupTrace::Native(25, -1))
        );
        assert_eq!(
            setup_trace("THEIA_SETUP_ERROR 25 7 -2147024891 317"),
            Some(SetupTrace::Failure(25, 7, -2147024891, 317))
        );
        for line in [
            "secret=example",
            "THEIA_SETUP_PHASE 38",
            "THEIA_SETUP_PHASE 25 secret",
            "THEIA_SETUP_ERROR 25 7 path 317",
            "THEIA_SETUP_NATIVE 25 0 secret",
        ] {
            assert_eq!(setup_trace(line), None);
        }
    }

    #[test]
    fn tagged_native_failure_preserves_phase_and_windows_code() {
        let code = 0x54000000 | (37 << 16) | 32;
        assert_eq!(install_status(code), Some((37, Some(32))));
        assert_eq!(install_status(37), Some((37, None)));
        assert_eq!(install_status(0x54000000 | (38 << 16) | 32), None);
        assert_eq!(install_status(0x54000000 | (37 << 16)), None);
        assert!(install_status_message(code)
            .unwrap()
            .contains("Windows: 32"));
    }

    #[test]
    fn native_swap_requests_are_bounded_and_repair_steps_survive_exit() {
        let old = "1".repeat(64);
        let new = "2".repeat(64);
        let stage = "a".repeat(32);
        let request = format!("THEIA_SETUP_SWAP {stage} {old} {new}");
        assert_eq!(
            swap_request(request.as_bytes()),
            Some((stage.as_str(), [0x11; 32], [0x22; 32]))
        );
        for invalid in [
            format!("THEIA_SETUP_SWAP ../{stage} {old} {new}"),
            format!("{request} extra"),
            format!("THEIA_SETUP_SWAP {stage} bad {new}"),
        ] {
            assert!(swap_request(invalid.as_bytes()).is_none());
        }
        assert_eq!(install_status(0x55030020), Some((37, Some(32))));
        assert_eq!(install_status(0x56040007), Some((37, None)));
        assert!(install_status_message(0x56040007)
            .unwrap()
            .contains("Этап 4"));
        assert_eq!(install_status(0x55080020), None);
        let mut evidence = RepairEvidence::default();
        evidence.observe(b"THEIA_SETUP_PHASE 37");
        evidence.observe(b"THEIA_SETUP_REPAIR_STEP 4");
        evidence.observe(b"THEIA_SETUP_ERROR 37 7 -2146233087 42");
        assert_eq!(evidence.refine_exit(37), 0x56040007);
        evidence.observe(b"THEIA_SETUP_REPAIR_STEP 3");
        evidence.observe(b"THEIA_SETUP_ERROR 37 7 -2147024864 43");
        assert_eq!(evidence.refine_exit(37), 0x55030020);
        assert_eq!(evidence.refine_exit(25), 25);
        assert_eq!(evidence.refine_exit(0x56040007), 0x56040007);
        evidence.observe(b"THEIA_SETUP_PHASE 27");
        evidence.observe(b"THEIA_SETUP_NATIVE 27 5");
        assert_eq!(evidence.refine_exit(27), 0x541b0005);
        assert_eq!(evidence.refine_exit(28), 28);
        evidence.observe(b"THEIA_SETUP_PHASE 28");
        assert_eq!(evidence.refine_exit(27), 27);
        evidence.observe(b"THEIA_SETUP_NATIVE 28 87");
        assert_eq!(evidence.refine_exit(28), 0x541c0057);
    }

    #[test]
    fn native_atomic_rename_preserves_backup_and_refuses_locked_image() {
        let path = std::env::temp_dir().join(format!("theia-native-swap-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let root = Scratch(path);
        let old = root.0.join("old.exe");
        let new = root.0.join("new.exe");
        let backup = root.0.join("backup.exe");
        std::fs::write(&old, b"old").unwrap();
        std::fs::write(&new, b"new").unwrap();
        std::fs::write(&backup, b"old").unwrap();
        let locked = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&old)
            .unwrap();
        assert!(atomic_image_rename(&new, &old).is_err());
        assert_eq!(std::fs::read(&old).unwrap(), b"old");
        drop(locked);
        atomic_image_rename(&new, &old).unwrap();
        assert_eq!(std::fs::read(&old).unwrap(), b"new");
        assert_eq!(std::fs::read(&backup).unwrap(), b"old");
        assert!(!new.exists());
    }

    #[test]
    fn installer_failure_codes_are_distinct() {
        let messages: std::collections::BTreeSet<_> = (20..=37).map(install_failure_text).collect();
        assert_eq!(messages.len(), 18);
        assert!(install_failure_text(21).contains("wintun.net"));
        assert!(install_failure_text(22).contains("Контрольная сумма"));
        assert!(install_failure_text(24).contains("Подпись"));
        assert!(install_failure_text(28).contains("ACL"));
    }

    #[test]
    fn native_powershell_parses_installer_and_rejects_foreign_entries() {
        // Execute only extracted pure verification logic and an explicitly
        // declined install. No Program Files, SCM, registry or network access.
        let system = windows_mode::known_folder(&FOLDERID_System).unwrap();
        let powershell = system
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        let probe = r#"
$ErrorActionPreference = 'Stop'
$source = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadLine()))
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw ($errors | Out-String) }
$declined = $false
try {
    & ([ScriptBlock]::Create($source)) -TheiaExe 'unused' -TheiaSha256 ('0'*64) -ConfirmInstall:$false
} catch {
    $declined = $_.Exception.Data['TheiaSetupExit'] -eq 20
}
if (!$declined) { throw 'Declined setup did not return the typed input failure.' }
$verify = $ast.Find({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Test-ProtectedDescriptor'}, $true)
if ($null -eq $verify) { throw 'Missing semantic ACL verifier.' }
. ([ScriptBlock]::Create($verify.Extent.Text))
# Real .NET security descriptors in the same PowerShell 5.1 as the installer.
# The reported failure was P versus PAI, with identical ACEs.
foreach ($sddl in @(
    'O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)',
    'O:BAG:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)',
    'O:BAG:BAD:PAI(A;;FA;;;BA)(A;;FA;;;SY)',
    'O:BAG:BAD:P(A;;GA;;;SY)(A;;FA;;;BA)'
)) {
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
    if (!(Test-ProtectedDescriptor $descriptor)) { throw "Equivalent protected descriptor rejected: $sddl" }
}
foreach ($sddl in @(
    'O:BAG:BAD:AI(A;;FA;;;SY)(A;;FA;;;BA)',
    'O:SYG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)',
    'O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)',
    'O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;WD)',
    'O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)',
    'O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;SY)',
    'O:BAG:BAD:P(A;;FA;;;SY)(A;;FR;;;BA)',
    'O:BAG:BAD:P(A;ID;FA;;;SY)(A;;FA;;;BA)',
    'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;;FA;;;BA)',
    'O:BAG:BAD:P(D;;FA;;;SY)(A;;FA;;;BA)',
    'O:BAG:BAD:P'
)) {
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($sddl)
    if (Test-ProtectedDescriptor $descriptor) { throw "Unexpected ACL accepted: $sddl" }
}
$native = $ast.Find({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-SetupNative'}, $true)
if ($null -eq $native) { throw 'Missing native process runner.' }
. ([ScriptBlock]::Create($native.Extent.Text))
$cmd = Join-Path ([Environment]::SystemDirectory) 'cmd.exe'
if ((Invoke-SetupNative $cmd '/d /c "echo fixture 1>&2 & exit /b 0"' 27) -ne 0) { throw 'Successful stderr command rejected.' }
if ((Invoke-SetupNative $cmd '/d /c "echo fixture 1>&2 & exit /b 5"' 28) -ne 5) { throw 'Native error code was lost.' }
$function = $ast.Find({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-ExactNames'}, $true)
if ($null -eq $function) { throw 'Missing inventory verifier.' }
. ([ScriptBlock]::Create($function.Extent.Text))
$dir = Join-Path ([IO.Path]::GetTempPath()) ('theia-repair-test-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($dir)
try {
    Assert-ExactNames $dir @()
    $replace = $ast.Find({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Replace-PendingImage'}, $true)
    if ($null -eq $replace) { throw 'Missing repair replacement function.' }
    . ([ScriptBlock]::Create($replace.Extent.Text))
    $old = Join-Path $dir 'old'
    $new = Join-Path $dir 'new'
    $backup = Join-Path $dir 'backup'
    [IO.File]::WriteAllText($old, 'old')
    [IO.File]::WriteAllText($new, 'new')
    Replace-PendingImage $new $old $backup
    if ([IO.File]::ReadAllText($old) -cne 'new' -or [IO.File]::ReadAllText($backup) -cne 'old' -or (Test-Path -LiteralPath $new)) {
        throw 'Native repair replacement did not preserve the old image.'
    }
    [IO.File]::Delete($backup)
    [IO.File]::WriteAllText($new, 'third')
    $locked = [IO.File]::Open($old, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $refused = $false
        try { Replace-PendingImage $new $old $backup } catch { $refused = $true }
        if (!$refused) { throw 'Replacement ignored sharing restrictions.' }
    } finally { $locked.Dispose() }
    if ([IO.File]::ReadAllText($old) -cne 'new') { throw 'Locked image changed.' }
    foreach ($leaf in @($old,$new,$backup)) { [IO.File]::Delete($leaf) }
    # The cleanup function's inventory contract is tested on disposable
    # paths. The actual ACL verifier is exercised independently above.
    $cleanup = $ast.Find({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Remove-SetupStage'}, $true)
    if ($null -eq $cleanup) { throw 'Missing setup stage cleanup.' }
    . ([ScriptBlock]::Create($cleanup.Extent.Text))
    function Assert-ProtectedEntry([string]$Path, [bool]$Directory) {
        $item = Get-Item -LiteralPath $Path -Force
        if ([bool]$item.PSIsContainer -ne $Directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected fixture object.'
        }
    }
    $stage = Join-Path $dir 'stage'
    [void][IO.Directory]::CreateDirectory($stage)
    $known = Join-Path $stage 'theia-client.exe'
    [IO.File]::WriteAllText($known, 'fixture')
    try {
        foreach ($name in @('foreign','previous-theia-client.exe')) {
            $unknown = Join-Path $stage $name
            [IO.File]::WriteAllText($unknown, 'retain')
            $refused = $false
            try { Remove-SetupStage $stage @() } catch { $refused = $true }
            if (!$refused -or !(Test-Path -LiteralPath $known) -or !(Test-Path -LiteralPath $unknown)) {
                throw 'Cleanup mutated an unverified stage.'
            }
            [IO.File]::Delete($unknown)
        }
        $ledger = Join-Path $stage 'ledger'
        [void][IO.Directory]::CreateDirectory($ledger)
        Remove-SetupStage $stage @()
        if (Test-Path -LiteralPath $stage) { throw 'Owned stage was not removed.' }
    } finally {
        if (Test-Path -LiteralPath $stage) {
            foreach ($name in @('foreign','previous-theia-client.exe','theia-client.exe')) {
                [IO.File]::Delete((Join-Path $stage $name))
            }
            $ledger = Join-Path $stage 'ledger'
            if (Test-Path -LiteralPath $ledger) { [IO.Directory]::Delete($ledger,$false) }
            [IO.Directory]::Delete($stage,$false)
        }
    }
    [IO.File]::WriteAllText((Join-Path $dir 'owned'), 'fixture')
    Assert-ExactNames $dir @('owned')
    foreach ($names in @(@{values=@()}, @{values=@('foreign')}, @{values=@('owned','missing')})) {
        $rejected = $false
        try { Assert-ExactNames $dir $names.values } catch { $rejected = $true }
        if (!$rejected) { throw 'Foreign or missing inventory was accepted.' }
    }
} finally {
    foreach ($leaf in @('owned','old','new','backup')) { [IO.File]::Delete((Join-Path $dir $leaf)) }
    [IO.Directory]::Delete($dir, $false)
}
"#;
        let mut child = Command::new(powershell)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                probe,
            ])
            .current_dir(&system)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut input = child.stdin.take().unwrap();
            writeln!(input, "{}", STANDARD.encode(SCRIPT.as_bytes())).unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn native_loader_consumes_private_script_then_config_and_preserves_exit_code() {
        let system = windows_mode::known_folder(&FOLDERID_System).unwrap();
        let powershell = system
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        // Exercise the actual production loader, with a harmless script
        // standing in for installation. No filesystem/network/SCM mutation.
        let fixture = r#"
param($TheiaExe,$TheiaSha256,$ExpectedRoot,$ConfigSha256,$ConfigBytes,
    $DownloadWintun,$RepairOnly,$DeferFinalize,$NativeReplace,$ConfirmInstall,$Confirm)
if ([Text.Encoding]::UTF8.GetString($ConfigBytes) -ne 'fixture-policy' -or
    $TheiaExe -ne 'literal test value' -or !$RepairOnly -or !$DeferFinalize -or
    !$NativeReplace -or !$ConfirmInstall -or !$DownloadWintun -or $Confirm) { throw 'Incorrect loader arguments' }
[Console]::WriteLine('THEIA_SETUP_PHASE 27')
[Console]::WriteLine('THEIA_SETUP_NATIVE 27 5')
[Console]::WriteLine('THEIA_SETUP_ERROR 27 7 -2147024891 42')
[Console]::WriteLine('untrusted fixture content')
$e = [Exception]::new('fixture')
$e.Data['TheiaSetupExit'] = 27
if ($env:THEIA_TEST_NATIVE -eq '1') { $e.Data['TheiaSetupHResult'] = [int]-2147024891 }
if ($env:THEIA_TEST_NATIVE -in @('2','3')) {
    [Console]::WriteLine('THEIA_SETUP_PHASE 37')
    [Console]::WriteLine('THEIA_SETUP_REPAIR_STEP 3')
    $reply = [Console]::In.ReadLine()
    if ($reply -cne 'THEIA_SETUP_SWAP_RESULT 32') { throw 'Missing private swap reply' }
    $e.Data['TheiaSetupExit'] = [int]37
    $e.Data['TheiaSetupRepairStep'] = [int]3
    $e.Data['TheiaSetupCategory'] = [int]7
    if ($env:THEIA_TEST_NATIVE -eq '2') { $e.Data['TheiaSetupWin32'] = [int]32 }
}
throw $e
"#;
        for mode in ["0", "1", "2", "3"] {
            let mut child = Command::new(&powershell)
                .args([
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-EncodedCommand",
                    &encoded_script(),
                ])
                .env("THEIA_SETUP_EXE", "literal test value")
                .env("THEIA_TEST_NATIVE", mode)
                .env("THEIA_SETUP_REPAIR", "1")
                .env_remove("THEIA_SETUP_SITE_SHA")
                .env_remove("THEIA_SETUP_IP_SHA")
                .current_dir(&system)
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            {
                let mut input = child.stdin.take().unwrap();
                writeln!(input, "{}", STANDARD.encode(fixture)).unwrap();
                writeln!(input, "{}", STANDARD.encode("fixture-policy")).unwrap();
                if matches!(mode, "2" | "3") {
                    writeln!(input, "THEIA_SETUP_SWAP_RESULT 32").unwrap();
                }
            }
            let output = child.wait_with_output().unwrap();
            assert_eq!(
                output.status.code(),
                Some(match mode {
                    "0" => 27,
                    "1" => 0x54000000 | (27 << 16) | 5,
                    "2" => 0x55030020,
                    _ => 0x56030007,
                })
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            let events: Vec<_> = stdout.lines().filter_map(setup_trace).collect();
            let mut expected = vec![
                SetupTrace::Phase(27),
                SetupTrace::Native(27, 5),
                SetupTrace::Failure(27, 7, -2147024891, 42),
            ];
            if matches!(mode, "2" | "3") {
                expected.extend([SetupTrace::Phase(37), SetupTrace::RepairStep(3)]);
            }
            assert_eq!(events, expected);
        }
    }

    #[test]
    fn native_loader_swap_request_uses_production_pipe_and_one_response() {
        let system = windows_mode::known_folder(&FOLDERID_System).unwrap();
        let powershell = system
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        let fixture = r#"
param($TheiaExe,$TheiaSha256,$ExpectedRoot,$ConfigSha256,$ConfigBytes,
    $DownloadWintun,$RepairOnly,$DeferFinalize,$NativeReplace,$ConfirmInstall,$Confirm)
if (!$NativeReplace -or !$RepairOnly) { throw 'Incorrect swap flags' }
[Console]::WriteLine('THEIA_SETUP_PHASE 37')
[Console]::WriteLine('THEIA_SETUP_REPAIR_STEP 3')
$stage = 'a' * 32
$old = '1' * 64
$new = '2' * 64
[Console]::WriteLine("THEIA_SETUP_SWAP $stage $old $new")
if ([Console]::In.ReadLine() -cne 'THEIA_SETUP_SWAP_RESULT 32') { throw 'Missing swap response' }
[Console]::WriteLine("THEIA_SETUP_SWAP $stage $old $new")
if ($null -ne [Console]::In.ReadLine()) { throw 'Duplicate request was answered' }
[Console]::WriteLine('THEIA_SETUP_ERROR 37 7 -2147024864 42')
$e = [Exception]::new('fixture')
$e.Data['TheiaSetupExit'] = 37
throw $e
"#;
        let mut child = Command::new(powershell)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                &encoded_script(),
            ])
            .env("THEIA_SETUP_REPAIR", "1")
            .env_remove("THEIA_SETUP_SITE_SHA")
            .env_remove("THEIA_SETUP_IP_SHA")
            .current_dir(&system)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let reader = std::thread::spawn(move || {
            let mut calls = 0;
            let evidence = read_installer_output(
                stdout,
                receiver,
                |stage, old, new| {
                    calls += 1;
                    assert_eq!(stage, "a".repeat(32));
                    assert_eq!(old, [0x11; 32]);
                    assert_eq!(new, [0x22; 32]);
                    Err(io::Error::from_raw_os_error(32))
                },
                |phase| assert_eq!(phase, 37),
            );
            assert_eq!(calls, 1);
            evidence
        });
        let mut input = child.stdin.take().unwrap();
        writeln!(input, "{}", STANDARD.encode(fixture)).unwrap();
        writeln!(input, "{}", STANDARD.encode("fixture-policy")).unwrap();
        sender.send(input).unwrap();
        drop(sender);
        let code = child.wait().unwrap().code().unwrap() as u32;
        let evidence = reader.join().unwrap();
        assert_eq!(code, 37);
        assert_eq!(evidence.refine_exit(code), 0x55030020);
    }

    #[test]
    fn installer_command_is_bounded_and_contains_no_user_data() {
        let encoded = encoded_script();
        assert!(encoded.len() < MAX_ENCODED_COMMAND);
        assert!(STANDARD.decode(encoded).is_ok());
        let proxy = include_str!("../../../../../../examples/anti-dpi.toml");
        assert!(parse_policy(proxy.as_bytes()).is_err());
        assert!(parse_policy(proxy.replace("system_proxy", "tun").as_bytes()).is_ok());
    }
}
