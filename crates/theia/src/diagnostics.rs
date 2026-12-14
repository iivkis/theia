//! Bounded, privacy-preserving diagnostics for both roles and CI binaries.
//!
//! Only compile-time event names and explicitly typed numeric/boolean/static
//! fields enter the logger. Never pass credentials, target hosts, user IDs,
//! paths, HTTP headers, config text, or packet contents to this module.

use std::{
    env, fs,
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, SyncSender, TrySendError},
        OnceLock,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// One process retains at most two 25 MiB segments (50 MiB total).
pub const MAX_LOG_BYTES: u64 = 50 * 1024 * 1024;
const SEGMENT_BYTES: u64 = MAX_LOG_BYTES / 2;
const QUEUE_CAPACITY: usize = 4096;
/// Accommodates 12 simultaneous CLI processes plus owner/helper/runtime headroom.
pub const MAX_SESSIONS: usize = 16;
const RETENTION: Duration = Duration::from_secs(7 * 24 * 60 * 60);
// Bounded startup-only lock acquisition; not a network or CI timeout.
const ADMISSION_WAIT: Duration = Duration::from_secs(1);
const ADMISSION_POLL: Duration = Duration::from_millis(2);
const EXPORT_SEGMENT_BYTES: u64 = 2 * 1024 * 1024;
const EXPORT_MAX_BYTES: u64 = 16 * 1024 * 1024;
static WRITE_FAILED: AtomicBool = AtomicBool::new(false);
static LOGGER: OnceLock<Option<Logger>> = OnceLock::new();
static START: OnceLock<Instant> = OnceLock::new();
static SEQUENCE: AtomicU64 = AtomicU64::new(1);
static OPERATIONS: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl Level {
    fn configured(value: Option<&str>) -> Self {
        match value {
            Some("error") => Self::Error,
            Some("warn") => Self::Warn,
            Some("debug") => Self::Debug,
            Some("trace") => Self::Trace,
            _ => Self::Info,
        }
    }

    fn allows(self, event: Self) -> bool {
        event <= self
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
            Self::Trace => "TRACE",
        }
    }
}

/// Deliberately excludes arbitrary strings and Debug-formatted objects.
#[derive(Clone, Copy)]
pub enum Value {
    Count(u64),
    Flag(bool),
    Label(&'static str),
}

enum Message {
    Line(String),
    Flush(mpsc::Sender<()>),
}

struct Logger {
    directory: PathBuf,
    protected: bool,
    level: Level,
    sender: SyncSender<Message>,
    dropped: std::sync::Arc<AtomicU64>,
    dropped_total: AtomicU64,
    queued_total: AtomicU64,
}

pub fn init() {
    let _ = LOGGER.get_or_init(start_logger);
}

// The elevated owner/helper must never follow a user-controlled trace path.
// The caller creates and verifies the administrator-only directory first.
#[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
pub(crate) fn init_protected(directory: Option<&Path>) {
    let _ = LOGGER.get_or_init(|| {
        match directory.map(|path| open_logger_in(path, Level::Info, true)) {
            Some(Ok(logger)) => Some(logger),
            _ => {
                eprintln!("theia: protected trace unavailable; diagnostics are incomplete");
                None
            }
        }
    });
}

/// Log native operation boundaries without formatting errors or their inputs.
#[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
pub(crate) fn io_stage<T>(
    component: &'static str,
    stage: &'static str,
    work: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let id = next_id();
    let start = Instant::now();
    emit(
        Level::Info,
        component,
        "stage_started",
        &[
            ("stage", Value::Label(stage)),
            ("operation", Value::Count(id)),
        ],
        file!(),
        line!(),
    );
    let result = work();
    let elapsed = start.elapsed().as_millis() as u64;
    match &result {
        Ok(_) => emit(
            Level::Info,
            component,
            "stage_completed",
            &[
                ("stage", Value::Label(stage)),
                ("operation", Value::Count(id)),
                ("duration_ms", Value::Count(elapsed)),
            ],
            file!(),
            line!(),
        ),
        Err(error) => {
            let category = match error.kind() {
                io::ErrorKind::PermissionDenied => "permission_denied",
                io::ErrorKind::NotFound => "not_found",
                io::ErrorKind::AlreadyExists => "already_exists",
                io::ErrorKind::InvalidInput => "invalid_input",
                io::ErrorKind::InvalidData => "invalid_data",
                io::ErrorKind::TimedOut => "timed_out",
                io::ErrorKind::Unsupported => "unsupported",
                io::ErrorKind::WouldBlock => "would_block",
                _ => "other",
            };
            emit(
                Level::Error,
                component,
                "stage_failed",
                &[
                    ("stage", Value::Label(stage)),
                    ("operation", Value::Count(id)),
                    ("duration_ms", Value::Count(elapsed)),
                    ("category", Value::Label(category)),
                    (
                        "os_code",
                        Value::Count(u64::from(error.raw_os_error().unwrap_or(0) as u32)),
                    ),
                ],
                file!(),
                line!(),
            );
        }
    }
    result
}

/// Operation IDs correlate events inside one process without exposing peers.
pub fn next_id() -> u64 {
    OPERATIONS.fetch_add(1, Ordering::Relaxed)
}

/// Never log a formatted error, network destination, config path or input.
pub fn emit(
    level: Level,
    component: &'static str,
    event: &'static str,
    fields: &[(&'static str, Value)],
    source: &'static str,
    line: u32,
) {
    let Some(logger) = LOGGER.get_or_init(start_logger) else {
        return;
    };
    if !logger.level.allows(level) {
        return;
    }
    let epoch_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let since_start_ms = START.get_or_init(Instant::now).elapsed().as_millis();
    let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let mut record = format!(
        "unix_ms={epoch_ms} elapsed_ms={since_start_ms} seq={seq} pid={} thread={:?} level={} component={component} event={event} at={source}:{line}",
        std::process::id(),
        thread::current().id(),
        level.label(),
    );
    for (key, value) in fields {
        use std::fmt::Write as _;
        match value {
            Value::Count(value) => {
                let _ = write!(record, " {key}={value}");
            }
            Value::Flag(value) => {
                let _ = write!(record, " {key}={value}");
            }
            Value::Label(value) => {
                let _ = write!(record, " {key}={value}");
            }
        }
    }
    record.push('\n');
    match logger.sender.try_send(Message::Line(record)) {
        Ok(()) => {
            logger.queued_total.fetch_add(1, Ordering::Relaxed);
        }
        Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
            logger.dropped.fetch_add(1, Ordering::Relaxed);
            logger.dropped_total.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Wait for pending diagnostics at normal CLI exit; never run on Tokio workers.
pub fn flush() {
    if let Some(Some(logger)) = LOGGER.get() {
        let (sender, receiver) = mpsc::channel();
        if logger.sender.try_send(Message::Flush(sender)).is_ok() {
            let _ = receiver.recv_timeout(Duration::from_secs(3));
        }
    }
}

fn start_logger() -> Option<Logger> {
    if env::var_os("THEIA_TRACE_OFF").is_some_and(|value| value == "1") {
        return None;
    }
    match open_logger() {
        Ok(logger) => Some(logger),
        Err(error) => {
            // Paths are deliberately omitted, even when the path itself is the error.
            eprintln!(
                "theia: file trace unavailable ({:?}, os={:?}); diagnostics are incomplete",
                error.kind(),
                error.raw_os_error()
            );
            None
        }
    }
}

fn log_directory() -> PathBuf {
    if let Some(path) = env::var_os("THEIA_TRACE_DIR").filter(|path| !path.is_empty()) {
        return PathBuf::from(path);
    }
    // Portable builds keep diagnostics beside the running executable, never
    // under the working directory or a hidden per-user application folder.
    env::current_exe()
        .ok()
        .and_then(|image| adjacent_logs(&image))
        .unwrap_or_default()
}

fn adjacent_logs(image: &Path) -> Option<PathBuf> {
    image
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(|parent| parent.join("logs"))
}

fn private_directory(path: &Path) -> io::Result<()> {
    // Create private from the first filesystem operation. A separate chmod
    // leaves a public-mode interval and races with another process starting
    // in the same trace directory. Never chmod an existing directory.
    if !path.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path)?;
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe trace directory",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe trace directory",
            ));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "trace directory not private",
            ));
        }
    }
    Ok(())
}

fn open_logger() -> io::Result<Logger> {
    let directory = log_directory();
    if directory.as_os_str().is_empty() {
        return Err(io::Error::other("cannot locate executable log directory"));
    }
    private_directory(&directory)?;
    let level = Level::configured(env::var("THEIA_TRACE_LEVEL").ok().as_deref());
    open_logger_in(&directory, level, false)
}

fn open_logger_in(directory: &Path, level: Level, protected: bool) -> io::Result<Logger> {
    #[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
    let directory_pin = if protected {
        Some(crate::routing::windows_guard::service::pin_machine_directory(directory)?)
    } else {
        None
    };
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let base = format!("theia-{}-{stamp}.trace", std::process::id());
    let lease = reserve_session(directory, &base, MAX_SESSIONS, SystemTime::now(), protected)?;
    let name = format!("{base}.log");
    let mut sink = RotatingFile::new(directory.join(name), SEGMENT_BYTES, protected)?;
    if level.allows(Level::Info) {
        sink.write(&format!(
            "unix_ms={} pid={} level=INFO component=diagnostics event=trace_opened version={}\n",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            std::process::id(),
            crate::version()
        ))?;
    }
    let (sender, receiver) = mpsc::sync_channel(QUEUE_CAPACITY);
    let dropped = std::sync::Arc::new(AtomicU64::new(0));
    let lost = dropped.clone();
    thread::Builder::new()
        .name("theia-trace-writer".into())
        .spawn(move || {
            // Held until the writer and its files are closed, even after panic.
            let _lease = lease;
            #[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
            let _directory_pin = directory_pin;
            let mut sink = sink;
            while let Ok(message) = receiver.recv() {
                let count = lost.swap(0, Ordering::Relaxed);
                if count != 0 {
                    let warning = format!(
                        "unix_ms={} level=WARN component=diagnostics event=queue_overflow dropped={count}\n",
                        SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()
                    );
                    if sink.write(&warning).is_err() {
                        WRITE_FAILED.store(true, Ordering::Release);
                        eprintln!("theia: trace write failed; diagnostics are incomplete");
                        break;
                    }
                }
                match message {
                    Message::Line(line) => {
                        if sink.write(&line).is_err() {
                            WRITE_FAILED.store(true, Ordering::Release);
                        eprintln!("theia: trace write failed; diagnostics are incomplete");
                            break;
                        }
                    }
                    Message::Flush(reply) => {
                        if let Some(file) = sink.file.as_mut() {
                            if file.flush().is_err() {
                                WRITE_FAILED.store(true, Ordering::Release);
                            }
                        }
                        let _ = reply.send(());
                    }
                }
            }
        })?;
    Ok(Logger {
        directory: directory.to_path_buf(),
        protected,
        level,
        sender,
        dropped,
        dropped_total: AtomicU64::new(0),
        queued_total: AtomicU64::new(0),
    })
}

// Match only names generated by this logger; never collect configuration,
// recovery files, unrelated logs, or paths supplied by the user.
fn trace_base(name: &str, suffix: &str) -> Option<(String, u128)> {
    let base = name.strip_suffix(suffix)?;
    let core = base.strip_prefix("theia-")?.strip_suffix(".trace")?;
    let (pid, stamp) = core.split_once('-')?;
    if pid.is_empty()
        || stamp.is_empty()
        || !pid.bytes().all(|b| b.is_ascii_digit())
        || !stamp.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    pid.parse::<u32>().ok()?;
    Some((base.to_owned(), stamp.parse().ok()?))
}

fn lock_file(path: &Path, protected: bool) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    crate::bounded_input::no_follow(&mut options);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(all(
        windows,
        target_arch = "x86_64",
        not(any(feature = "client-runtime", test))
    ))]
    {
        if protected {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        crate::windows_paths::reject_machine_path(path)?;
    }
    #[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
    let file = if protected {
        crate::routing::windows_guard::service::machine_file(path, true)?
    } else {
        options.open(path)?
    };
    #[cfg(not(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test))))]
    let file = {
        let _ = protected;
        options.open(path)?
    };
    let meta = file.metadata()?;
    if !crate::bounded_input::regular_file(&meta) || meta.len() != 0 {
        return Err(io::Error::other("unsafe trace lease"));
    }
    Ok(file)
}

// A matching generated name is not ownership evidence. In machine
// storage validate ACL, regular type and single-link identity before
// rotation/retention; never normalize or overwrite unexpected files.
fn existing_trace(path: &Path, protected: bool) -> io::Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if !crate::bounded_input::regular_file(&meta) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
    if protected {
        let mut options = fs::OpenOptions::new();
        options.read(true);
        crate::bounded_input::no_follow(&mut options);
        let file = options.open(path)?;
        crate::routing::windows_guard::service::verify_machine_file(&file)?;
    }
    #[cfg(not(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test))))]
    let _ = protected;
    Ok(true)
}

// Retry only actual contention. A permanent lock error must not be
// disguised as a busy admission, and the budget is monotonic wall time.
fn acquire_admission(file: &fs::File, budget: Duration) -> io::Result<()> {
    let started = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(fs::TryLockError::Error(error)) => return Err(error),
            Err(fs::TryLockError::WouldBlock) => {}
        }
        let remaining = budget.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "trace admission busy",
            ));
        }
        thread::sleep(remaining.min(ADMISSION_POLL));
    }
}

fn reserve_session(
    directory: &Path,
    base: &str,
    limit: usize,
    now: SystemTime,
    protected: bool,
) -> io::Result<fs::File> {
    let admission = lock_file(&directory.join(".theia-trace-admission.lock"), protected)?;
    // Never wait on a potentially stalled process while holding a
    // runtime or network lock. All ACL and inventory checks stay intact.
    acquire_admission(&admission, ADMISSION_WAIT)?;
    let mut sessions = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some((base, stamp)) = name.to_str().and_then(|n| trace_base(n, ".lease")) else {
            continue;
        };
        sessions.push((stamp, base));
        if sessions.len() > 4096 {
            return Err(io::Error::other("trace inventory exceeds limit"));
        }
    }
    sessions.sort_unstable();
    let now_ns = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut count = sessions.len();
    for (stamp, old) in sessions {
        let expired = now_ns.saturating_sub(stamp) >= RETENTION.as_nanos();
        if count < limit && !expired {
            continue;
        }
        let lease_path = directory.join(format!("{old}.lease"));
        let Ok(lease) = lock_file(&lease_path, protected) else {
            continue;
        };
        if lease.try_lock().is_err() {
            continue; // a live writer owns this session
        }
        let mut inventory = Vec::new();
        let mut verified = true;
        for suffix in [".log", ".log.1"] {
            let path = directory.join(format!("{old}{suffix}"));
            match existing_trace(&path, protected) {
                Ok(true) => inventory.push(path),
                Ok(false) => {}
                Err(_) => verified = false,
            }
        }
        if !verified {
            continue;
        }
        let mut removed = true;
        for path in inventory {
            if fs::remove_file(path).is_err() {
                removed = false;
            }
        }
        drop(lease);
        if removed && fs::remove_file(lease_path).is_ok() {
            count -= 1;
        }
    }
    if count >= limit {
        return Err(io::Error::other(
            "trace storage reserved by active sessions",
        ));
    }
    let lease_path = directory.join(format!("{base}.lease"));
    let lease = lock_file(&lease_path, protected)?;
    lease
        .try_lock()
        .map_err(|_| io::Error::other("trace session busy"))?;
    Ok(lease)
}

/// Status is independent of the networking/ownership state.
pub fn trace_status() -> String {
    let status = match LOGGER.get() {
        Some(Some(_)) if WRITE_FAILED.load(Ordering::Acquire) => "Журнал: ошибка записи",
        Some(Some(_)) => "Журнал: активен",
        _ => "Журнал: недоступен или отключён",
    };
    let path = LOGGER
        .get()
        .and_then(Option::as_ref)
        .map_or_else(log_directory, |logger| logger.directory.clone());
    let display: String = path
        .to_string_lossy()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let result =
        format!("{status}\nКаталог: {display}\nОбычные логи: папка logs рядом с программой.");
    let result = if let Some(Some(logger)) = LOGGER.get() {
        format!("{result}\nОчередь журнала (этот процесс): принято {}, отброшено {}. Принято не означает записано на диск.",
            logger.queued_total.load(Ordering::Relaxed),
            logger.dropped_total.load(Ordering::Relaxed))
    } else {
        result
    };
    #[cfg(all(
        windows,
        target_arch = "x86_64",
        any(feature = "client-runtime", test)
    ))]
    let result = format!("{result}\nСлужба TUN: logs рядом с установленным EXE. До завершения установки: %ProgramFiles%\\TheiaAntiDpiLogs (администратор).");
    result
}

/// Open only the actual logger directory, without a shell or elevation.
pub(crate) fn open_log_directory() -> io::Result<()> {
    let directory = LOGGER
        .get()
        .and_then(Option::as_ref)
        .map_or_else(log_directory, |logger| logger.directory.clone());
    if !directory.is_absolute() || !directory.is_dir() {
        return Err(io::ErrorKind::NotFound.into());
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::FOLDERID_Windows;
        let windows = crate::windows_paths::known_folder(&FOLDERID_Windows)?;
        std::process::Command::new(windows.join("explorer.exe"))
            .arg(&directory)
            .spawn()?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Explicit local export of recent trace segments, no network and no
/// configuration/ledger files. A separate new file is never overwritten.
pub fn export_recent() -> io::Result<PathBuf> {
    let logger = LOGGER
        .get()
        .and_then(Option::as_ref)
        .ok_or_else(|| io::Error::other("trace unavailable"))?;
    flush();
    export_from(&logger.directory, logger.protected)
}

/// Shared TUI action: only invoked by explicit user input.
pub(crate) fn export_message() -> String {
    let result = match export_recent() {
        Ok(path) => {
            let display: String = path
                .to_string_lossy()
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            format!("Журнал сохранён локально:\n{display}")
        }
        Err(error) => format!(
            "Экспорт журнала не выполнен ({:?}).\n{}",
            error.kind(),
            trace_status()
        ),
    };
    #[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
    let result = {
        let machine = match crate::routing::windows_guard::service::export_machine_trace() {
            Ok([installed, bootstrap]) => format!(
                "{}\n{}",
                machine_export_message("Журнал службы TUN", installed),
                machine_export_message("Журнал установки TUN", bootstrap)
            ),
            Err(error) => machine_export_message("Системные журналы TUN", Err(error)),
        };
        format!("{result}\n\n{machine}")
    };
    format!("{result}\n\nПеред отправкой проверьте содержимое. Автоматической отправки нет.")
}

#[cfg(any(test, all(windows, target_arch = "x86_64", feature = "client-runtime")))]
fn machine_export_message(label: &str, outcome: io::Result<PathBuf>) -> String {
    match outcome {
        Ok(path) => {
            let display: String = path
                .to_string_lossy()
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            format!("{label}: сохранён локально.\n{display}")
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            format!("{label}: записей пока нет.")
        }
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            format!("{label}: доступ запрещён (код ОС: {:?}). Для экспорта откройте Theia от имени администратора.", error.raw_os_error())
        }
        Err(error) => format!(
            "{label}: экспорт не выполнен ({:?}, код ОС: {:?}).",
            error.kind(),
            error.raw_os_error()
        ),
    }
}

pub(crate) fn export_from(directory: &Path, protected: bool) -> io::Result<PathBuf> {
    #[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
    let _directory_pin = if protected {
        Some(crate::routing::windows_guard::service::pin_machine_directory(directory)?)
    } else {
        None
    };
    private_directory(directory)?;
    let mut sources = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some((_, stamp)) = trace_base(name, ".log").or_else(|| trace_base(name, ".log.1"))
        else {
            continue;
        };
        let meta = fs::symlink_metadata(entry.path())?;
        if crate::bounded_input::regular_file(&meta) {
            sources.push((stamp, name.to_owned()));
        }
        if sources.len() > 4096 {
            return Err(io::Error::other("trace inventory exceeds limit"));
        }
    }
    // With a bounded export, the current segment must have priority over
    // its rotated predecessor. Both have the same session timestamp.
    sources.sort_unstable_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.ends_with(".log.1").cmp(&b.1.ends_with(".log.1")))
            .then_with(|| a.1.cmp(&b.1))
    });
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let output = directory.join(format!("theia-diagnostic-{stamp}.txt"));
    let mut file = new_file(&output, protected)?;
    let result = (|| -> io::Result<()> {
        let mut remaining = EXPORT_MAX_BYTES;
        let mut copied = 0;
        for (_, name) in sources {
            if remaining <= 512 {
                break;
            }
            let mut options = fs::OpenOptions::new();
            options.read(true);
            crate::bounded_input::no_follow(&mut options);
            let Ok(mut source) = options.open(directory.join(&name)) else {
                continue;
            };
            #[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
            if protected
                && crate::routing::windows_guard::service::verify_machine_file(&source).is_err()
            {
                continue;
            }
            let meta = source.metadata()?;
            if !crate::bounded_input::regular_file(&meta) {
                continue;
            }
            let take = meta.len().min(EXPORT_SEGMENT_BYTES).min(remaining - 512);
            source.seek(SeekFrom::Start(meta.len() - take))?;
            let mut bytes = Vec::new();
            source.take(take).read_to_end(&mut bytes)?;
            // A tail can start in a partial record. Keep only complete lines.
            let start = if meta.len() > take {
                bytes
                    .iter()
                    .position(|b| *b == b'\n')
                    .map_or(bytes.len(), |i| i + 1)
            } else {
                0
            };
            let end = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
            if start >= end {
                continue;
            }
            let header = format!("\n--- {name} (recent complete records) ---\n");
            file.write_all(header.as_bytes())?;
            file.write_all(&bytes[start..end])?;
            remaining -= (header.len() + end - start) as u64;
            copied += 1;
        }
        if copied == 0 {
            return Err(io::Error::other("no readable trace records"));
        }
        file.sync_all()
    })();
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(&output);
        return Err(error);
    }
    Ok(output)
}

struct RotatingFile {
    active: PathBuf,
    previous: PathBuf,
    file: Option<fs::File>,
    size: u64,
    segment_bytes: u64,
    protected: bool,
}

impl RotatingFile {
    fn new(active: PathBuf, segment_bytes: u64, protected: bool) -> io::Result<Self> {
        if segment_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero segment limit",
            ));
        }
        let previous = active.with_extension("log.1");
        let file = new_file(&active, protected)?;
        Ok(Self {
            active,
            previous,
            file: Some(file),
            size: 0,
            segment_bytes,
            protected,
        })
    }

    fn write(&mut self, record: &str) -> io::Result<()> {
        let bytes = record.as_bytes();
        let length = u64::try_from(bytes.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "record too large"))?;
        if length > self.segment_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "record exceeds segment",
            ));
        }
        if self.size + length > self.segment_bytes {
            // Drop the old handle before rename, including on Windows.
            if let Some(file) = self.file.as_mut() {
                file.flush()?;
            }
            drop(self.file.take());
            if !existing_trace(&self.active, self.protected)? {
                return Err(io::ErrorKind::NotFound.into());
            }
            if existing_trace(&self.previous, self.protected)? {
                fs::remove_file(&self.previous)?;
            }
            fs::rename(&self.active, &self.previous)?;
            self.file = Some(new_file(&self.active, self.protected)?);
            self.size = 0;
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("trace writer is closed"))?;
        file.write_all(bytes)?;
        file.flush()?;
        self.size += length;
        Ok(())
    }
}

fn new_file(path: &Path, protected: bool) -> io::Result<fs::File> {
    #[cfg(all(
        windows,
        target_arch = "x86_64",
        not(any(feature = "client-runtime", test))
    ))]
    {
        if protected {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        crate::windows_paths::reject_machine_path(path)?;
    }
    #[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
    if protected {
        return crate::routing::windows_guard::service::machine_file(path, false);
    }
    #[cfg(not(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test))))]
    let _ = protected;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[macro_export]
macro_rules! diag {
    ($level:ident, $component:literal, $event:literal $(, $key:literal = $value:expr)* $(,)?) => {
        $crate::diagnostics::emit(
            $crate::diagnostics::Level::$level, $component, $event,
            &[$(($key, $value)),*], file!(), line!()
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory() -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("theia-trace-test-{}-{stamp}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn admission_distinguishes_contention_and_recovers_after_release() {
        let dir = directory();
        let path = dir.join(".theia-trace-admission.lock");
        let owner = lock_file(&path, false).unwrap();
        let contender = lock_file(&path, false).unwrap();
        acquire_admission(&owner, Duration::ZERO).unwrap();
        let error = acquire_admission(&contender, Duration::ZERO).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        drop(owner);
        acquire_admission(&contender, Duration::ZERO).unwrap();
        drop(contender);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn retention_preserves_complete_inventory_when_a_segment_is_foreign() {
        let dir = directory();
        let old = "theia-1-1.trace";
        let lease = reserve_session(&dir, old, 2, UNIX_EPOCH, false).unwrap();
        let active = dir.join(format!("{old}.log"));
        let foreign = dir.join(format!("{old}.log.1"));
        fs::write(&active, b"old\n").unwrap();
        fs::create_dir(&foreign).unwrap();
        drop(lease);
        let now = UNIX_EPOCH + Duration::from_secs(9 * 24 * 60 * 60);
        let lease = reserve_session(&dir, "theia-2-777600000000000.trace", 2, now, false).unwrap();
        assert_eq!(fs::read(&active).unwrap(), b"old\n");
        assert!(foreign.is_dir());
        assert!(dir.join(format!("{old}.lease")).is_file());
        drop(lease);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn retention_never_removes_live_or_unrelated_files() {
        let dir = directory();
        let now = UNIX_EPOCH + Duration::from_secs(9 * 24 * 60 * 60);
        let old = "theia-1-1.trace";
        let live = "theia-2-777600000000000.trace";
        let new = "theia-3-777600000000001.trace";
        let old_lease = reserve_session(&dir, old, 2, UNIX_EPOCH, false).unwrap();
        fs::write(dir.join(format!("{old}.log")), b"old\n").unwrap();
        drop(old_lease);
        let live_lease = reserve_session(&dir, live, 2, UNIX_EPOCH, false).unwrap();
        fs::write(dir.join(format!("{live}.log")), b"live\n").unwrap();
        fs::write(dir.join("anti-dpi.toml"), b"unrelated").unwrap();
        let new_lease = reserve_session(&dir, new, 2, now, false).unwrap();
        assert!(!dir.join(format!("{old}.log")).exists());
        assert!(dir.join(format!("{live}.log")).exists());
        assert!(dir.join("anti-dpi.toml").exists());
        assert!(reserve_session(&dir, "theia-4-777600000000002.trace", 2, now, false).is_err());
        drop((live_lease, new_lease));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn export_copies_only_named_trace_segments_and_preserves_input() {
        let dir = directory();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::write(dir.join("theia-1-123.trace.log"), b"event=fixture\npartial").unwrap();
        fs::write(dir.join("theia-1-123.trace.log.1"), b"event=previous\n").unwrap();
        fs::write(dir.join("anti-dpi.toml"), b"not-for-export").unwrap();
        let output = export_from(&dir, false).unwrap();
        let text = fs::read_to_string(output).unwrap();
        assert!(text.find("event=fixture").unwrap() < text.find("event=previous").unwrap());
        assert!(!text.contains("partial"));
        assert!(!text.contains("not-for-export"));
        assert!(dir.join("anti-dpi.toml").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    #[ignore = "requires disposable elevated installer CI with a protected fixture directory"]
    fn native_protected_export_preserves_acl_and_refuses_aliases() {
        use crate::routing::windows_guard::service::verify_machine_file;

        assert_eq!(env::var("CI").as_deref(), Ok("true"));
        assert_eq!(env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        assert_eq!(
            env::var("RUNNER_ENVIRONMENT").as_deref(),
            Ok("github-hosted")
        );
        let dir = PathBuf::from(env::var_os("ProgramFiles").unwrap())
            .join("TheiaAntiDpi")
            .join("logs")
            .join("trace-export-fixture");
        let _pin = crate::routing::windows_guard::service::pin_machine_directory(&dir).unwrap();
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);

        let valid = dir.join("theia-1-123.trace.log");
        let foreign = dir.join("fixture-unrelated");
        let alias = dir.join("theia-2-456.trace.log");
        let input = b"event=fixture_valid\npartial_record";
        new_file(&valid, true).unwrap().write_all(input).unwrap();
        new_file(&foreign, true)
            .unwrap()
            .write_all(b"event=fixture_alias_must_not_export\n")
            .unwrap();
        fs::hard_link(&foreign, &alias).unwrap();

        let output = export_from(&dir, true).unwrap();
        let exported = fs::File::open(&output).unwrap();
        verify_machine_file(&exported).unwrap();
        let text = fs::read_to_string(&output).unwrap();
        assert!(text.contains("event=fixture_valid"));
        assert!(!text.contains("partial_record"));
        assert!(!text.contains("fixture_alias_must_not_export"));
        assert_eq!(fs::read(&valid).unwrap(), input);
        assert_eq!(
            fs::read(&foreign).unwrap(),
            b"event=fixture_alias_must_not_export\n"
        );
        drop(exported);
        fs::remove_file(output).unwrap();
        fs::remove_file(valid).unwrap();

        // Only a named hardlink remains; fail rather than report an empty
        // successful export. The source and its alias remain untouched.
        assert!(export_from(&dir, true).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        assert_eq!(fs::read(&alias).unwrap(), fs::read(&foreign).unwrap());
        fs::remove_file(alias).unwrap();
        fs::remove_file(foreign).unwrap();
    }

    #[test]
    fn protected_export_reports_success_and_failure_independently() {
        let installed = machine_export_message(
            "Журнал службы TUN",
            Ok(PathBuf::from("installed-report.txt")),
        );
        let bootstrap = machine_export_message(
            "Журнал установки TUN",
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        );
        let combined = format!("{installed}\n{bootstrap}");
        assert!(combined.contains("installed-report.txt"));
        assert!(combined.contains("Журнал установки TUN: доступ запрещён"));
        assert!(combined.contains("администратора"));
        assert!(
            machine_export_message("Журнал", Err(io::ErrorKind::NotFound.into()))
                .contains("записей пока нет")
        );
        assert!(
            machine_export_message("Журнал", Err(io::ErrorKind::InvalidData.into()))
                .contains("InvalidData")
        );
    }

    #[test]
    fn default_logs_are_beside_executable_not_working_directory() {
        let dir = std::env::temp_dir().join("portable-theia");
        assert_eq!(
            adjacent_logs(&dir.join("theia.exe")),
            Some(dir.join("logs"))
        );
        assert_eq!(adjacent_logs(Path::new("theia.exe")), None);
    }

    #[test]
    fn trace_levels_are_ordered_and_invalid_values_default_to_info() {
        let levels = [
            Level::Error,
            Level::Warn,
            Level::Info,
            Level::Debug,
            Level::Trace,
        ];
        for (index, configured) in levels.iter().enumerate() {
            for (event_index, event) in levels.iter().enumerate() {
                assert_eq!(configured.allows(*event), event_index <= index);
            }
        }
        assert_eq!(Level::configured(None), Level::Info);
        assert_eq!(Level::configured(Some("info")), Level::Info);
        assert_eq!(Level::configured(Some("invalid")), Level::Info);
        assert_eq!(Level::configured(Some("error")), Level::Error);
        assert_eq!(Level::configured(Some("warn")), Level::Warn);
        assert_eq!(Level::configured(Some("debug")), Level::Debug);
        assert_eq!(Level::configured(Some("trace")), Level::Trace);
    }

    #[test]
    fn two_segments_never_exceed_total_budget_and_keep_recent_context() {
        let dir = directory();
        let mut writer = RotatingFile::new(dir.join("trace.log"), 128, false).unwrap();
        for index in 0..100 {
            writer
                .write(&format!("sequence={index:03} payload=static\n"))
                .unwrap();
        }
        let active = fs::read_to_string(dir.join("trace.log")).unwrap();
        let previous = fs::read_to_string(dir.join("trace.log.1")).unwrap();
        assert!(active.contains("sequence=099"));
        assert!(previous.contains("sequence=09"));
        assert!(active.len() <= 128);
        assert!(previous.len() <= 128);
        assert!(active.len() + previous.len() <= 256);
        drop(writer);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refuses_oversized_record_and_preserves_existing_file() {
        let dir = directory();
        let mut writer = RotatingFile::new(dir.join("trace.log"), 10, false).unwrap();
        writer.write("ok\n").unwrap();
        assert!(writer.write("very-long-record\n").is_err());
        assert_eq!(fs::read_to_string(dir.join("trace.log")).unwrap(), "ok\n");
        drop(writer);
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_directory_is_created_without_relaxing_existing_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let root = directory();
        let nested = root.join("new").join("logs");
        private_directory(&nested).unwrap();
        for path in [root.join("new"), nested.clone()] {
            let mode = fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }

        let existing = root.join("existing");
        fs::create_dir(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(private_directory(&existing).is_err());
        assert_eq!(
            fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
            0o755
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn trace_directory_never_follows_final_symlink() {
        use std::os::unix::fs::symlink;

        let root = directory();
        let target = root.join("target");
        private_directory(&target).unwrap();
        let link = root.join("link");
        symlink(&target, &link).unwrap();
        assert!(private_directory(&link).is_err());
        assert_eq!(fs::read_dir(target).unwrap().count(), 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_public_directory_and_protects_created_log_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = directory();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(private_directory(&dir).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        private_directory(&dir).unwrap();
        let writer = RotatingFile::new(dir.join("trace.log"), 100, false).unwrap();
        assert_eq!(
            writer
                .file
                .as_ref()
                .unwrap()
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        drop(writer);
        fs::remove_dir_all(dir).unwrap();
    }
}
