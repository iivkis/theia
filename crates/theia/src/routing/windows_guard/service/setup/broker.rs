//! One UAC-authorized local UI session. The elevated helper never opens
//! another TUI and never grants the user direct access to the machine pipe.
//! Each side pins the kernel peer PID; the helper exposes only typed actions.
use super::super::super::identity::UI_BROKER_PIPE_PREFIX;
use super::super::{self as service, installation, pipe, SetupIssue, UiState};
use super::maintenance::{self, Operation as MaintenanceOperation};
use super::{
    decode_path, denied, digest, dispatch_inner, encode_path, hash, hex, parse_policy, read_pinned,
    spawn_elevated, verify_installed, Plan, Process, EXIT_CHANGED, EXIT_CONFLICT, EXIT_INSTALL,
    MAX_CONFIG, MAX_IMAGE,
};
use crate::anti_dpi::session::{Binding, TunCounters};
use crate::anti_dpi::{authority::Candidate, Document};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    io,
    os::windows::io::AsRawHandle,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions},
    time::{sleep, timeout},
};
use windows_sys::Win32::{
    Foundation::{LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT},
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::SECURITY_IDENTIFICATION,
    System::{
        Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId},
        Threading::{
            GetProcessId, OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

const LIMIT: usize = 512;
const CONNECT_WAIT: Duration = Duration::from_secs(30);
const OP_WAIT: Duration = Duration::from_secs(240);
const POLL: Duration = Duration::from_millis(750);
const IO_WAIT: Duration = Duration::from_secs(5);

// The UI may cancel preparation, but it cannot claim to cancel a committed
// activation or interrupt a privileged filesystem/SCM transaction.
#[derive(Default)]
struct ActivationGate(AtomicU8);

impl ActivationGate {
    fn cancel(&self) -> bool {
        self.0
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
    fn cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire) == 1
    }
    fn committed(&self) -> bool {
        self.0.load(Ordering::Acquire) == 2
    }
    fn commit(&self) -> bool {
        self.0
            .compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Install,
    Repair,
    Existing,
    Manage,
    Maintenance(MaintenanceOperation),
}
impl Mode {
    fn token(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Repair => "repair",
            Self::Existing => "existing",
            Self::Manage => "manage",
            Self::Maintenance(op) => op.name(),
        }
    }
    fn parse(value: &str) -> Option<Self> {
        match value {
            "install" => Some(Self::Install),
            "repair" => Some(Self::Repair),
            "existing" => Some(Self::Existing),
            "manage" => Some(Self::Manage),
            "update" | "uninstall" | "reinstall" => {
                MaintenanceOperation::parse(value).map(Self::Maintenance)
            }
            _ => None,
        }
    }
}

pub(crate) struct BrokerPlan {
    plan: Option<Plan>,
    image: PathBuf,
    image_hash: [u8; 32],
    mode: Mode,
    document: Option<Document>,
}
impl BrokerPlan {
    pub(crate) fn prepare(path: &Path, issue: Option<SetupIssue>) -> io::Result<Self> {
        let mode = match issue {
            Some(SetupIssue::MissingInstallation) => Mode::Install,
            Some(SetupIssue::IncompleteInstallation) => Mode::Repair,
            Some(
                SetupIssue::InvalidInstallation
                | SetupIssue::MissingService
                | SetupIssue::MaintenancePending
                | SetupIssue::RetirementPending,
            ) => return Err(denied()),
            _ => {
                let root = installation::root()?;
                if std::fs::symlink_metadata(root)
                    .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
                {
                    Mode::Install
                } else {
                    Mode::Existing
                }
            }
        };
        let plan = if mode == Mode::Repair {
            Plan::prepare_repair(path)?
        } else {
            Plan::prepare(path)?
        };
        let (_, bytes) = read_pinned(&plan.path, MAX_CONFIG)?;
        if hash(&bytes) != plan.policy {
            return Err(denied());
        }
        let document = parse_policy(&bytes)?;
        if !document.anti_dpi.consent.direct_egress || document.anti_dpi.resolver.is_none() {
            return Err(denied());
        }
        Ok(Self {
            image: plan.image.clone(),
            image_hash: plan.image_hash,
            plan: Some(plan),
            mode,
            document: Some(document),
        })
    }
    pub(crate) fn prepare_management() -> io::Result<Self> {
        let image = std::env::current_exe()?;
        let (_, bytes) = read_pinned(&image, MAX_IMAGE)?;
        Ok(Self {
            plan: None,
            image,
            image_hash: hash(&bytes),
            mode: Mode::Manage,
            document: None,
        })
    }
    pub(crate) fn prepare_maintenance(op: MaintenanceOperation) -> io::Result<Self> {
        let mut plan = Self::prepare_management()?;
        // Compare canonical protected scope, not case-sensitive lexical
        // prefixes (which miss DOS aliases and alternate path spelling).
        crate::windows_paths::reject_machine_path(&plan.image)?;
        plan.mode = Mode::Maintenance(op);
        Ok(plan)
    }
    pub(crate) fn maintenance_operation(&self) -> Option<MaintenanceOperation> {
        match self.mode {
            Mode::Maintenance(op) => Some(op),
            _ => None,
        }
    }
    pub(crate) fn manages(&self) -> bool {
        matches!(self.mode, Mode::Manage | Mode::Maintenance(_))
    }
    pub(crate) fn installs(&self) -> bool {
        self.mode == Mode::Install
    }
    pub(crate) fn repairs(&self) -> bool {
        self.mode == Mode::Repair
    }
    pub(crate) fn document(&self) -> Option<&Document> {
        self.document.as_ref()
    }
}

#[derive(Clone)]
pub(crate) struct BrokerView {
    pub state: UiState,
    pub release: Option<[u8; 32]>,
    pub revision: Option<u64>,
    pub notice: String,
    pub generation: u64,
    metrics: Option<(TunCounters, std::time::Instant)>,
}
impl BrokerView {
    pub(crate) fn counters(&self) -> Option<TunCounters> {
        let (metrics, at) = self.metrics?;
        (self.state == UiState::Connected && at.elapsed() <= Duration::from_secs(2))
            .then_some(metrics)
    }
}
impl Default for BrokerView {
    fn default() -> Self {
        Self {
            state: UiState::Preparing,
            release: None,
            revision: None,
            notice: "Подключение TUN · подтверждение Windows…".into(),
            generation: 0,
            metrics: None,
        }
    }
}

enum Request {
    Release([u8; 32]),
    Apply([u8; 32], [u8; 32]),
    Recover([u8; 32]),
    Maintenance([u8; 32]),
}
pub(crate) struct Broker {
    view: Arc<Mutex<BrokerView>>,
    requests: mpsc::SyncSender<Request>,
    pending: Arc<AtomicBool>,
    activation: Arc<ActivationGate>,
    management: bool,
    maintenance: Option<MaintenanceOperation>,
    thread: thread::JoinHandle<()>,
}
impl Broker {
    pub(crate) fn start(plan: BrokerPlan) -> Result<Self, String> {
        let view = Arc::new(Mutex::new(BrokerView::default()));
        let target = view.clone();
        let (requests, receiver) = mpsc::sync_channel(1);
        let pending = Arc::new(AtomicBool::new(false));
        let in_flight = pending.clone();
        let activation = Arc::new(ActivationGate::default());
        let gate = activation.clone();
        let management = plan.manages();
        let maintenance = plan.maintenance_operation();
        let thread = thread::Builder::new()
            .name("theia-tun-ui-broker".into())
            .spawn(move || {
                let result = parent(plan, &target, receiver, &in_flight, &gate);
                in_flight.store(false, Ordering::Release);
                if let Err(error) = result {
                    set_view(&target, UiState::Unknown, None, None, Some(error));
                }
            })
            .map_err(|_| "Не удалось запустить управление TUN.".to_owned())?;
        Ok(Self {
            view,
            requests,
            pending,
            activation,
            management,
            maintenance,
            thread,
        })
    }
    pub(crate) fn snapshot(&self) -> BrokerView {
        let mut view = self
            .view
            .lock()
            .map(|view| view.clone())
            .unwrap_or_else(|_| BrokerView {
                state: UiState::Unknown,
                ..BrokerView::default()
            });
        if self.pending.load(Ordering::Acquire) {
            view.state = UiState::Preparing;
            view.release = None;
        }
        view
    }
    pub(crate) fn management_only(&self) -> bool {
        self.management
    }
    pub(crate) fn maintenance_operation(&self) -> Option<MaintenanceOperation> {
        self.maintenance
    }
    pub(crate) fn commit_maintenance(
        &self,
        op: MaintenanceOperation,
        pin: [u8; 32],
    ) -> Result<(), String> {
        if self.maintenance != Some(op)
            || self.snapshot().release != Some(pin)
            || self
                .pending
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Err("Проверка обслуживания устарела.".into());
        }
        if self.requests.try_send(Request::Maintenance(pin)).is_err() {
            self.pending.store(false, Ordering::Release);
            return Err("Управление TUN недоступно.".into());
        }
        Ok(())
    }
    pub(crate) fn finished(&self) -> bool {
        self.thread.is_finished()
    }

    /// Check completion before sampling: if the worker completes between
    /// these operations, retain it for the next poll rather than dropping
    /// the last error or final disconnected observation.
    pub(crate) fn poll_snapshot(&self) -> (BrokerView, bool) {
        let finished = self.finished();
        let mut view = self.snapshot();
        if finished
            && matches!(
                view.state,
                UiState::Preparing | UiState::Connected | UiState::Stopping
            )
        {
            // A completed worker can no longer attest a live session.
            view.state = UiState::Unknown;
            view.notice = "Управление TUN завершилось без подтверждённого результата. Проверьте состояние сети. Журналы: F8.".into();
            view.generation = view.generation.saturating_add(1);
        }
        if finished {
            view.release = None;
            view.revision = None;
            view.metrics = None;
        }
        (view, finished)
    }
    pub(crate) fn cancel_preparation(&self) -> bool {
        self.activation.cancel()
    }
    fn request(&self, pin: [u8; 32], request: Request) -> Result<(), String> {
        let state = self.snapshot();
        let required = if matches!(&request, Request::Recover(_)) {
            UiState::Recovery
        } else {
            UiState::Connected
        };
        if state.state != required
            || state.release != Some(pin)
            || self
                .pending
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return Err("Состояние TUN изменилось или операция уже выполняется.".into());
        }
        if self.requests.try_send(request).is_err() {
            self.pending.store(false, Ordering::Release);
            return Err("Управление TUN недоступно.".into());
        }
        Ok(())
    }
    pub(crate) fn disconnect(&self, pin: [u8; 32]) -> Result<(), String> {
        self.request(pin, Request::Release(pin))
    }
    pub(crate) fn recover(&self, pin: [u8; 32]) -> Result<(), String> {
        self.request(pin, Request::Recover(pin))
    }
    pub(crate) fn apply(
        &self,
        pin: [u8; 32],
        path: &Path,
        reviewed: &Document,
    ) -> Result<(), String> {
        if self.management {
            return Err("Сначала отключите внешнюю сессию TUN; её профиль не изменяется.".into());
        }
        let (_, bytes) = read_pinned(path, MAX_CONFIG)
            .map_err(|_| "Не удалось проверить сохранённые настройки.".to_owned())?;
        let expected = reviewed
            .to_toml()
            .map_err(|_| "Настройки не прошли проверку.".to_owned())?;
        if bytes != expected.as_bytes() {
            return Err("Сохранённый профиль изменился после подтверждения.".into());
        }
        self.request(pin, Request::Apply(pin, hash(&bytes)))
    }
}
fn set_view(
    view: &Mutex<BrokerView>,
    state: UiState,
    release: Option<[u8; 32]>,
    revision: Option<u64>,
    notice: Option<String>,
) {
    if let Ok(mut view) = view.lock() {
        view.state = state;
        view.release = release;
        view.revision = revision;
        view.metrics = None;
        if let Some(notice) = notice {
            view.notice = notice;
            view.generation = view.generation.saturating_add(1);
        }
    }
}
fn set_observation_metrics(view: &Mutex<BrokerView>, metrics: Option<TunCounters>) {
    if let Ok(mut view) = view.lock() {
        view.metrics = metrics.map(|sample| (sample, std::time::Instant::now()));
    }
}
fn broker_pipe_name(nonce: [u8; 32]) -> String {
    format!("{UI_BROKER_PIPE_PREFIX}{}", hex(nonce))
}
fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}
async fn read_line(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<String> {
    let mut bytes = Vec::new();
    while bytes.len() < LIMIT {
        let b = stream.read_u8().await?;
        if b == b'\n' {
            return String::from_utf8(bytes).map_err(|_| denied());
        }
        if !(0x20..=0x7e).contains(&b) {
            return Err(denied());
        }
        bytes.push(b);
    }
    Err(denied())
}
async fn write_line(stream: &mut (impl AsyncWrite + Unpin), line: &str) -> io::Result<()> {
    if line.len() >= LIMIT {
        return Err(denied());
    }
    stream.write_all(line.as_bytes()).await?;
    stream.write_all(b"\n").await?;
    stream.flush().await
}
async fn initial_response(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    receiver: &mpsc::Receiver<Request>,
    activation: &ActivationGate,
    mut progress: impl FnMut(u32),
) -> io::Result<String> {
    let (mut reader, mut writer) = tokio::io::split(&mut *stream);
    let mut cancel_sent = false;
    let first = loop {
        let line = {
            let read = read_line(&mut reader);
            tokio::pin!(read);
            loop {
                tokio::select! {
                    line = &mut read => break line?,
                    _ = sleep(Duration::from_millis(100)), if !cancel_sent => {
                        if activation.cancelled() {
                            write_line(&mut writer, "cancel").await?;
                            cancel_sent = true;
                        }
                    }
                }
            }
        };
        if let Some(raw) = line.strip_prefix("progress ") {
            let phase = raw
                .parse::<u32>()
                .ok()
                .filter(|v| (20..=37).contains(v))
                .ok_or_else(denied)?;
            if raw != phase.to_string() {
                return Err(denied());
            }
            progress(phase);
        } else {
            break line;
        }
    };
    if first != "prepared" {
        // Initial failures are legitimate, but a connected state
        // without the activation exchange is never authoritative.
        if first.starts_with("error ") {
            return Ok(first);
        }
        return Err(denied());
    }
    if !matches!(receiver.try_recv(), Err(mpsc::TryRecvError::Empty)) || !activation.commit() {
        return Ok("error 42".to_owned());
    }
    write_line(&mut writer, "activate").await?;
    loop {
        let line = read_line(&mut reader).await?;
        match line.as_str() {
            "progress 60" => progress(60),
            "progress 61" => progress(61),
            _ if line.starts_with("progress ") => return Err(denied()),
            _ => return Ok(line),
        }
    }
}

async fn wait_for_activation(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    parent_alive: impl Fn() -> bool,
) -> io::Result<()> {
    if !parent_alive() {
        return Err(denied());
    }
    timeout(IO_WAIT, write_line(stream, "prepared"))
        .await
        .map_err(|_| denied())??;
    if !matches!(timeout(IO_WAIT, read_line(stream)).await, Ok(Ok(line)) if line == "activate")
        || !parent_alive()
    {
        return Err(denied());
    }
    Ok(())
}

fn create_server(name: &str, sid: &str) -> io::Result<NamedPipeServer> {
    // A SID returned by the operating system is numeric. No arbitrary SDDL.
    if !sid.starts_with("S-1-")
        || sid.len() > 184
        || !sid[2..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
    {
        return Err(denied());
    }
    let sddl: Vec<u16> = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})")
        .encode_utf16()
        .chain([0])
        .collect();
    let mut descriptor = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
        || descriptor.is_null()
    {
        return Err(denied());
    }
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(true)
        .max_instances(1)
        .reject_remote_clients(true);
    let result = unsafe {
        options.create_with_security_attributes_raw(
            name,
            (&mut attrs as *mut SECURITY_ATTRIBUTES).cast(),
        )
    };
    unsafe {
        LocalFree(descriptor);
    }
    result
}
fn phase_notice(phase: u32) -> &'static str {
    match phase {
        20 | 30 => "Проверка компонентов и состояния установки…",
        21 => "Получение официального Wintun…",
        22 => "Проверка контрольной суммы Wintun…",
        23 => "Подготовка защищённых файлов…",
        24 => "Проверка цифровой подписи драйвера…",
        25 => "Проверка конфигурации…",
        26..=28 => "Настройка системной службы…",
        29 => "Проверка результата установки…",
        31..=36 => "Проверка незавершённой установки…",
        37 => "Восстановление исполняемого файла…",
        60 => "Запуск системной службы и подготовка сети…",
        61 => "Проверка готовности службы TUN…",
        _ => "Подготовка TUN…",
    }
}

async fn install_with_progress(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    args: Vec<String>,
) -> Result<u32, u32> {
    let phase = Arc::new(AtomicU32::new(20));
    let observed = phase.clone();
    let cancelled = Arc::new(AtomicBool::new(false));
    let worker_cancelled = cancelled.clone();
    let mut worker = tokio::task::spawn_blocking(move || {
        dispatch_inner(&args, Some(observed), Some(worker_cancelled))
    });
    let (mut reader, mut writer) = tokio::io::split(&mut *stream);
    let mut early = [0u8; 1];
    let mut last = 0;
    let mut connected = true;
    loop {
        tokio::select! {
            result = &mut worker => {
                let code = result.map_err(|_| EXIT_INSTALL)?;
                return if cancelled.load(Ordering::Acquire) { Err(42) } else { Ok(code) };
            }
            // Before "prepared", no input can authorize a mutation.
            // Any early byte (including cancel) or EOF revokes preparation.
            // Read of a single byte is cancellation-safe across progress polls.
            _ = reader.read(&mut early), if connected => {
                cancelled.store(true, Ordering::Release);
                connected = false;
            }
            _ = sleep(Duration::from_millis(150)), if connected => {
                let next = phase.load(Ordering::Acquire);
                if next != last {
                    if !matches!(timeout(IO_WAIT, write_line(&mut writer, &format!("progress {next}"))).await, Ok(Ok(()))) {
                        // Never abandon the blocking transaction or drop its
                        // machine lease while it may still be mutating state.
                        cancelled.store(true, Ordering::Release);
                        connected = false;
                    }
                    last = next;
                }
            }
        }
    }
}

// Keep timeouts distinct from peer exit, malformed IPC and operation refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BrokerDeadline {
    Handshake,
    Preparation,
    Activation,
    Mutation,
    Observation,
}
impl BrokerDeadline {
    fn code(self) -> u32 {
        match self {
            Self::Handshake => 55,
            Self::Preparation => 56,
            Self::Activation => 57,
            Self::Mutation => 58,
            Self::Observation => 59,
        }
    }
    fn initial(gate: &ActivationGate) -> Self {
        if gate.committed() {
            Self::Activation
        } else {
            Self::Preparation
        }
    }
    fn error(self) -> io::Error {
        io::Error::new(io::ErrorKind::TimedOut, self)
    }
}
impl std::fmt::Display for BrokerDeadline {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "TUN broker deadline {}", self.code())
    }
}
impl std::error::Error for BrokerDeadline {}

fn broker_failure(error: &io::Error) -> String {
    if let Some(deadline) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<BrokerDeadline>())
    {
        return operation_error(deadline.code());
    }
    crate::diag!(
        Warn,
        "tun_setup",
        "broker_ipc_failed",
        "os_code" =
            crate::diagnostics::Value::Count(u64::from(error.raw_os_error().unwrap_or(0) as u32))
    );
    "Связь с управляющим процессом TUN потеряна. Состояние не подтверждено; проверьте журнал и восстановление сети. Журналы: F8.".into()
}

fn operation_error(code: u32) -> String {
    crate::diag!(
        Warn,
        "tun_setup",
        "broker_operation_failed",
        "code" = crate::diagnostics::Value::Count(u64::from(code))
    );
    if let Some(issue) = service::ConnectIssue::from_code(code) {
        return issue.message();
    }
    if let Some(message) = super::install_status_message(code) {
        return message;
    }
    let detail = match code {
        10 => "Настройки или программа изменились после подтверждения.",
        11 => "Обнаружена другая сессия или требуется восстановление сети.",
        12 => "Не удалось подтвердить установленные компоненты.",
        38 => "Установленный профиль отличается от выбранного. Настройки не заменены.",
        39 => "Служба не подтвердила подключение. Проверьте восстановление сети.",
        40 => "Не удалось подтвердить отключение. Сеть может оставаться заблокированной.",
        41 => "Настройки сохранены локально, но изменение TUN не подтверждено.",
        42 => "Подготовка отменена до активации. Незавершённая установка может потребовать восстановления.",
        43 => "Время установки истекло. Незавершённое состояние сохранено; проверьте установку перед повтором.",
        55 => "Управляющий процесс не подтвердил связь после запроса прав Windows.",
        56 => "Подготовка не подтверждена вовремя. Проверьте состояние установки перед повтором.",
        57 => "После подтверждения активации результат не получен вовремя. Проверьте состояние сети.",
        58 => "Результат операции не получен вовремя. Проверьте состояние перед повтором.",
        59 => "Служба не ответила на проверку состояния вовремя. Сеть может оставаться защищённой.",
        _ => "Результат операции TUN неизвестен. Подробности в журнале.",
    };
    format!("TUN-{code}: {detail} Журналы: F8.")
}
fn parse_state(line: &str) -> io::Result<(UiState, Option<[u8; 32]>, Option<u64>)> {
    let fields: Vec<_> = line.split(' ').collect();
    match fields.as_slice() {
        ["state", "connected", pin, rev] => Ok((
            UiState::Connected,
            Some(digest(pin).ok_or_else(denied)?),
            Some(
                rev.parse::<u64>()
                    .ok()
                    .filter(|v| *v > 0)
                    .ok_or_else(denied)?,
            ),
        )),
        ["state", "disconnected"] => Ok((UiState::Disconnected, None, None)),
        ["state", "preparing"] => Ok((UiState::Preparing, None, None)),
        ["state", "stopping"] => Ok((UiState::Stopping, None, None)),
        ["state", "recovery"] => Ok((UiState::Recovery, None, None)),
        ["state", "recovery", pin] => Ok((
            UiState::Recovery,
            Some(digest(pin).ok_or_else(denied)?),
            None,
        )),
        ["state", "unknown"] => Ok((UiState::Unknown, None, None)),
        _ => Err(denied()),
    }
}
// A startup failure can carry independently observed recovery/disconnected
// evidence, but can never confer authority to attach to a running owner.
fn startup_failure(line: &str) -> io::Result<Option<(u32, &str)>> {
    let Some(rest) = line.strip_prefix("failed ") else {
        return Ok(None);
    };
    let (raw, state) = rest.split_once(' ').ok_or_else(denied)?;
    let code = raw.parse::<u32>().map_err(|_| denied())?;
    if raw != code.to_string()
        || !(matches!(code, EXIT_INSTALL | 38) || service::ConnectIssue::from_code(code).is_some())
        || !matches!(
            parse_state(state)?.0,
            UiState::Recovery | UiState::Disconnected
        )
    {
        return Err(denied());
    }
    Ok(Some((code, state)))
}

fn startup_failure_line(code: u32, state: &str) -> Option<String> {
    let line = format!("failed {code} {state}");
    startup_failure(&line).ok().flatten()?;
    Some(line)
}

type Observation = (UiState, Option<[u8; 32]>, Option<u64>, Option<TunCounters>);
fn observation(line: &str) -> io::Result<Observation> {
    let (base, metrics) = match line.split_once(" metrics ") {
        Some((base, raw)) => (base, Some(TunCounters::parse(raw).ok_or_else(denied)?)),
        None => (line, None),
    };
    let (state, pin, revision) = parse_state(base)?;
    if metrics.is_some() && state != UiState::Connected {
        return Err(denied());
    }
    Ok((state, pin, revision, metrics))
}

fn parent(
    plan: BrokerPlan,
    view: &Mutex<BrokerView>,
    receiver: mpsc::Receiver<Request>,
    pending: &AtomicBool,
    activation: &ActivationGate,
) -> Result<(), String> {
    let (_source, source_token, policy_hash) = if let Some(p) = &plan.plan {
        let (source, bytes) = read_pinned(&p.path, MAX_CONFIG).map_err(|_| operation_error(10))?;
        if hash(&bytes) != p.policy {
            return Err(operation_error(10));
        }
        (
            Some(source),
            encode_path(&p.path).map_err(|_| operation_error(10))?,
            p.policy,
        )
    } else if plan.manages() {
        (None, "-".into(), [0; 32])
    } else {
        return Err(operation_error(10));
    };
    let (_image, executable) =
        read_pinned(&plan.image, MAX_IMAGE).map_err(|_| operation_error(10))?;
    if hash(&executable) != plan.image_hash {
        return Err(operation_error(10));
    }
    let sid = crate::windows_control::current_user_sid().map_err(|_| operation_error(12))?;
    let mut nonce = [0; 32];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| operation_error(12))?;
    let args = format!(
        "anti-dpi tun-ui-session {} {} {} {} {} {} {}",
        plan.mode.token(),
        source_token,
        hex(policy_hash),
        hex(plan.image_hash),
        hex(nonce),
        std::process::id(),
        sid
    );
    if activation.cancelled() {
        return Err(operation_error(42));
    }
    let helper = spawn_elevated(&plan.image, &args)?;
    if activation.cancelled() {
        return Err(operation_error(42));
    }
    let helper_pid = unsafe { GetProcessId(helper.0) };
    if helper_pid == 0 {
        return Err(operation_error(12));
    }
    let result = runtime().map_err(|_| operation_error(12))?.block_on(async {
        let mut client = timeout(CONNECT_WAIT, async {
            loop {
                if unsafe { WaitForSingleObject(helper.0, 0) } == WAIT_OBJECT_0 {
                    return Err(denied());
                }
                match ClientOptions::new()
                    .security_qos_flags(SECURITY_IDENTIFICATION)
                    .open(broker_pipe_name(nonce))
                {
                    Ok(client) => {
                        let mut actual = 0;
                        if unsafe {
                            GetNamedPipeServerProcessId(client.as_raw_handle(), &mut actual)
                        } == 0
                            || actual != helper_pid
                        {
                            return Err(denied());
                        }
                        return Ok(client);
                    }
                    Err(_) => sleep(Duration::from_millis(100)).await,
                }
            }
        })
        .await
        .map_err(|_| BrokerDeadline::Handshake.error())??;
        if activation.cancelled() || !matches!(receiver.try_recv(), Err(mpsc::TryRecvError::Empty))
        {
            return Ok::<_, io::Error>(Some(operation_error(42)));
        }
        timeout(IO_WAIT, write_line(&mut client, "begin"))
            .await
            .map_err(|_| BrokerDeadline::Handshake.error())??;
        let initial = timeout(
            OP_WAIT,
            initial_response(&mut client, &receiver, activation, |phase| {
                if !activation.cancelled() {
                    set_view(
                        view,
                        UiState::Preparing,
                        None,
                        None,
                        Some(phase_notice(phase).into()),
                    );
                }
            }),
        )
        .await
        .map_err(|_| BrokerDeadline::initial(activation).error())??;
        if let Some(code) = initial
            .strip_prefix("error ")
            .and_then(|v| v.parse::<u32>().ok())
        {
            return Ok::<_, io::Error>(Some(operation_error(code)));
        }
        if let Some(op) = plan.maintenance_operation() {
            let pin = initial
                .strip_prefix("maintenance ")
                .and_then(digest)
                .ok_or_else(denied)?;
            set_view(
                view,
                UiState::Unknown,
                Some(pin),
                None,
                Some("Проверка обслуживания готова; подтвердите операцию.".into()),
            );
            loop {
                match receiver.try_recv() {
                    Ok(Request::Maintenance(expected)) if expected == pin => {
                        set_view(
                            view,
                            UiState::Preparing,
                            None,
                            None,
                            Some("Выполняется обслуживание TUN…".into()),
                        );
                        timeout(
                            IO_WAIT,
                            write_line(&mut client, &format!("commit {}", hex(pin))),
                        )
                        .await
                        .map_err(|_| BrokerDeadline::Mutation.error())??;
                        let response = timeout(OP_WAIT, read_line(&mut client))
                            .await
                            .map_err(|_| BrokerDeadline::Mutation.error())??;
                        if response == "maintenance done" {
                            let notice = match op {
                                MaintenanceOperation::Update => "Компоненты TUN обновлены.",
                                MaintenanceOperation::Uninstall => {
                                    "Рабочие компоненты TUN удалены; защищённые данные сохранены."
                                }
                                MaintenanceOperation::Reinstall => {
                                    "Компоненты TUN восстановлены; служба остановлена."
                                }
                            };
                            set_view(view, UiState::Unknown, None, None, Some(notice.into()));
                            return Ok(None);
                        }
                        let code = response
                            .strip_prefix("error ")
                            .and_then(|v| v.parse::<u32>().ok())
                            .ok_or_else(denied)?;
                        return Ok(Some(operation_error(code)));
                    }
                    Err(mpsc::TryRecvError::Disconnected) => return Ok(None),
                    Err(mpsc::TryRecvError::Empty) => {
                        timeout(IO_WAIT, write_line(&mut client, "status"))
                            .await
                            .map_err(|_| BrokerDeadline::Observation.error())??;
                        if timeout(IO_WAIT, read_line(&mut client))
                            .await
                            .map_err(|_| BrokerDeadline::Observation.error())??
                            != initial
                        {
                            return Err(denied());
                        }
                    }
                    _ => return Err(denied()),
                }
                sleep(POLL).await;
            }
        }
        let failure = startup_failure(&initial)?;
        if failure.is_some() && (plan.manages() || !activation.committed()) {
            return Err(denied());
        }
        let (state, pin, revision, metrics) =
            observation(failure.map_or(initial.as_str(), |(_, state)| state))?;
        let notice = if let Some((code, _)) = failure {
            let message = operation_error(code);
            match state {
                UiState::Recovery => {
                    format!("{message} Требуется отдельное подтверждение восстановления сети.")
                }
                UiState::Disconnected => {
                    format!("{message} Служба остановлена; защитное состояние не обнаружено.")
                }
                _ => return Err(denied()),
            }
        } else {
            match (plan.manages(), state) {
                (true, UiState::Connected) => {
                    "Подтверждена существующая сессия TUN. Можно отключить её отдельным действием."
                        .into()
                }
                (true, UiState::Recovery) => {
                    "Требуется восстановление сети. Подтвердите отдельное действие.".into()
                }
                (true, UiState::Disconnected) => "Активная сессия TUN не обнаружена.".into(),
                (_, UiState::Connected) => "TUN подключён.".into(),
                _ => "Состояние TUN требует проверки.".into(),
            }
        };
        set_view(view, state, pin, revision, Some(notice));
        set_observation_metrics(view, metrics);
        if failure.is_some() && state == UiState::Disconnected {
            // Preserve the actual failure and stopped observation when the
            // helper exits. A failed start must not be reported as success.
            return Ok(None);
        }
        // Release source pin after initial setup, so the UI can edit its file.
        drop(_source);
        loop {
            let (command, wait) = match receiver.try_recv() {
                Ok(Request::Release(pin)) => (format!("release {}", hex(pin)), OP_WAIT),
                Ok(Request::Apply(pin, policy)) => {
                    (format!("apply {} {}", hex(pin), hex(policy)), OP_WAIT)
                }
                Ok(Request::Recover(pin)) => (format!("recover {}", hex(pin)), OP_WAIT),
                Ok(Request::Maintenance(_)) => return Err(denied()),
                Err(mpsc::TryRecvError::Disconnected) => return Ok(None),
                Err(mpsc::TryRecvError::Empty) => ("status".into(), IO_WAIT),
            };
            let mutation = command != "status";
            if mutation {
                set_view(
                    view,
                    UiState::Preparing,
                    None,
                    None,
                    Some("Выполняется операция TUN…".into()),
                );
            }
            let deadline = if mutation {
                BrokerDeadline::Mutation
            } else {
                BrokerDeadline::Observation
            };
            timeout(IO_WAIT, write_line(&mut client, &command))
                .await
                .map_err(|_| deadline.error())??;
            let response = timeout(wait, read_line(&mut client))
                .await
                .map_err(|_| deadline.error())??;
            if let Some(code) = response
                .strip_prefix("error ")
                .and_then(|v| v.parse::<u32>().ok())
            {
                set_view(
                    view,
                    UiState::Unknown,
                    None,
                    None,
                    Some(operation_error(code)),
                );
            } else {
                let (state, pin, revision, metrics) = observation(&response)?;
                set_view(
                    view,
                    state,
                    pin,
                    revision,
                    mutation.then(|| match state {
                        UiState::Connected => "Изменения применены. TUN подключён.".into(),
                        UiState::Disconnected => "TUN отключён.".into(),
                        _ => "Результат операции требует проверки.".into(),
                    }),
                );
                set_observation_metrics(view, metrics);
                if (mutation || failure.is_some()) && state == UiState::Disconnected {
                    pending.store(false, Ordering::Release);
                    return Ok(None);
                }
            }
            if mutation {
                pending.store(false, Ordering::Release);
            }
            sleep(POLL).await;
        }
    });
    match result {
        Ok(Some(error)) => Err(error),
        Ok(None) => Ok(()),
        Err(error) => Err(broker_failure(&error)),
    }
}

fn protected_source(source: &Document, installed: &Document, root: &Path) -> io::Result<Document> {
    let mut normalized = source.clone();
    if let Some(data) = &mut normalized.anti_dpi.geodata {
        let prior = installed.anti_dpi.geodata.as_ref().ok_or_else(denied)?;
        if data.manifest != prior.manifest {
            return Err(denied());
        }
        data.directory = root.join("geodata").to_str().ok_or_else(denied)?.to_owned();
    }
    Ok(normalized)
}
async fn live_binding() -> io::Result<Binding> {
    let handle = installation::ServiceHandle::open_for_status()?;
    let status = pipe::query(&handle, "status").await?;
    pipe::connected_binding(&status).ok_or_else(denied)
}
async fn with_metrics(mut line: String, binding: Binding) -> String {
    // An unavailable or stale snapshot is not a connection failure. Keep
    // this optional read well inside the normal broker observation budget.
    let sample = timeout(Duration::from_millis(400), async {
        let handle = installation::ServiceHandle::open_for_status().ok()?;
        let response = pipe::query(
            &handle,
            &format!(
                "metrics {} {} {}",
                hex(binding.instance),
                binding.revision,
                hex(binding.digest)
            ),
        )
        .await
        .ok()?;
        pipe::parse_metrics(&response, binding)
    })
    .await
    .ok()
    .flatten();
    if let Some(sample) = sample {
        line.push_str(" metrics ");
        line.push_str(&sample.wire());
    }
    line
}

async fn state_line(policy: &Path, owned: Option<Binding>) -> String {
    match service::ui_state(policy).await {
        UiState::Connected => {
            if let Ok(binding) = live_binding().await {
                if Some(binding) == owned {
                    return with_metrics(
                        format!(
                            "state connected {} {}",
                            hex(pipe::confirm(binding)),
                            binding.revision
                        ),
                        binding,
                    )
                    .await;
                }
            }
            "state unknown".into()
        }
        UiState::Disconnected => "state disconnected".into(),
        UiState::Preparing => "state preparing".into(),
        UiState::Stopping => "state stopping".into(),
        UiState::Recovery => {
            let pin = crate::routing::windows_guard::recovery::review_or_release(None)
                .ok()
                .and_then(|preview| service::recovery_confirmation(&preview));
            pin.map_or_else(
                || "state recovery".into(),
                |pin| format!("state recovery {}", hex(pin)),
            )
        }
        _ => "state unknown".into(),
    }
}
// No installation, policy publication or activation is reachable in this mode.
async fn management_binding() -> Option<Binding> {
    let (_, policy) = verify_installed(None).ok()?;
    if service::ui_state(&policy).await != UiState::Connected {
        return None;
    }
    let candidate = Candidate::read(&policy).ok()?;
    let binding = live_binding().await.ok()?;
    let confirmation = service::release_preview().await.ok()?;
    verified_attachment(candidate.digest(), binding, confirmation)
}

fn reviewed_start_binding(
    reviewed: [u8; 32],
    current: [u8; 32],
    binding: Binding,
) -> Option<Binding> {
    (reviewed == current && binding.digest == reviewed).then_some(binding)
}

fn verified_attachment(
    installed: [u8; 32],
    observed: Binding,
    confirmation: [u8; 32],
) -> Option<Binding> {
    (observed.digest == installed && pipe::confirm(observed) == confirmation).then_some(observed)
}

fn attached_state(owned: Option<Binding>, live: Option<Binding>) -> Option<String> {
    let binding = owned.filter(|binding| Some(*binding) == live)?;
    Some(format!(
        "state connected {} {}",
        hex(pipe::confirm(binding)),
        binding.revision
    ))
}

async fn management_state_line(policy: &Path, owned: Option<Binding>) -> String {
    if owned.is_some() {
        // Initial attachment verifies the complete package. Polling only
        // checks the exact same live binding through verified SCM/IPC,
        // never reattaches to a new generation or rehashes the EXE each tick.
        let live = live_binding().await.ok();
        if let (Some(line), Some(binding)) = (attached_state(owned, live), live) {
            return with_metrics(line, binding).await;
        }
    }
    // Recovery must work without the installed policy or a running service.
    // The existing journal review owns all proof and exclusive lease checks.
    match crate::routing::windows_guard::recovery::review_or_release(None) {
        Ok(preview) => {
            if let Some(pin) = service::recovery_confirmation(&preview) {
                return format!("state recovery {}", hex(pin));
            }
        }
        Err(_) => {
            return if matches!(crate::windows_mode::recovery_pending(), Ok(true)) {
                "state recovery".into()
            } else {
                "state unknown".into()
            }
        }
    }
    if service::ui_state(policy).await == UiState::Disconnected {
        "state disconnected".into()
    } else {
        "state unknown".into()
    }
}

async fn observed_state(mode: Mode, policy: &Path, owned: Option<Binding>) -> String {
    if mode == Mode::Manage {
        management_state_line(policy, owned).await
    } else {
        state_line(policy, owned).await
    }
}

fn reviewed_source(mode: Mode, token: &str, expected: [u8; 32]) -> io::Result<Option<PathBuf>> {
    if matches!(mode, Mode::Manage | Mode::Maintenance(_)) {
        return if token == "-" && expected == [0; 32] {
            Ok(None)
        } else {
            Err(denied())
        };
    }
    if token == "-" || expected == [0; 32] {
        return Err(denied());
    }
    decode_path(token).map(Some)
}

// Use the exact candidate already checked against the reviewed profile.
async fn start_installed(candidate: Candidate) -> io::Result<()> {
    let digest = candidate.digest();
    let enroll = super::first_publication(candidate.path());
    service::connect_reviewed(candidate, digest, enroll)
        .await
        .map(|_| ())
}
async fn apply_saved(
    source: &Path,
    policy: &Path,
    pin: [u8; 32],
    expected: [u8; 32],
) -> io::Result<Binding> {
    if std::fs::canonicalize(source)? == std::fs::canonicalize(policy)? {
        return Err(denied());
    }
    let (_source_pin, bytes) = read_pinned(source, MAX_CONFIG)?;
    if hash(&bytes) != expected {
        return Err(denied());
    }
    let next = parse_policy(&bytes)?;
    let (prior_bytes, prior) = {
        let mut prior = installation::protected(policy, false)?;
        let mut bytes = Vec::new();
        use std::io::Read as _;
        (&mut prior).take(MAX_CONFIG + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_CONFIG {
            return Err(denied());
        }
        let doc = parse_policy(&bytes)?;
        (bytes, doc)
    };
    let next = protected_source(&next, &prior, policy.parent().ok_or_else(denied)?)?;
    prior.accepts_replacement(&next).map_err(|_| denied())?;
    next.prepare().map_err(|_| denied())?;
    if !next.anti_dpi.consent.direct_egress || next.anti_dpi.resolver.is_none() {
        return Err(denied());
    }
    // Never release a different live generation. The old policy must be
    // the exact installed configuration, not just a matching revision.
    let old = Candidate::read(policy).map_err(|_| denied())?;
    let service_handle = installation::ServiceHandle::open_for_status()?;
    let status = pipe::query(&service_handle, "status").await?;
    let binding = pipe::connected_binding(&status).ok_or_else(denied)?;
    if binding.digest != old.digest() || pipe::confirm(binding) != pin {
        return Err(denied());
    }
    drop(service_handle);
    service::disconnect(Some(pin)).await?;
    // The guarded writer takes the exclusive machine lease and checks bytes
    // again. No configuration is replaced while a machine session is live.
    next.save(policy, Some(&prior_bytes))
        .map_err(|_| denied())?;
    let candidate = Candidate::read(policy).map_err(|_| denied())?;
    if candidate.document() != &next {
        return Err(denied());
    }
    let reviewed = candidate.digest();
    start_installed(candidate).await?;
    let current = Candidate::read(policy).map_err(|_| denied())?;
    let binding = live_binding().await?;
    reviewed_start_binding(reviewed, current.digest(), binding).ok_or_else(denied)
}
pub(super) fn dispatch(args: &[String]) -> u32 {
    let [mode, source, expected, image_hash, nonce, pid, sid] = args else {
        return EXIT_CHANGED;
    };
    let (Some(mode), Some(expected), Some(image_hash), Some(nonce), Ok(pid)) = (
        Mode::parse(mode),
        // The zero sentinel is legal only for the management form.
        if expected == &"0".repeat(64) {
            Some([0; 32])
        } else {
            digest(expected)
        },
        digest(image_hash),
        digest(nonce),
        pid.parse::<u32>(),
    ) else {
        return EXIT_CHANGED;
    };
    let Ok(source) = reviewed_source(mode, source, expected) else {
        return EXIT_CHANGED;
    };
    if pid == 0 {
        return EXIT_CHANGED;
    }
    let image = match std::env::current_exe() {
        Ok(path) => path,
        Err(_) => return EXIT_CHANGED,
    };
    let Ok((_image_pin, executable)) = read_pinned(&image, MAX_IMAGE) else {
        return EXIT_CHANGED;
    };
    if hash(&executable) != image_hash {
        return EXIT_CHANGED;
    }
    // Retain a kernel process handle for the entire session so a reused PID
    // cannot inherit the authorization. A closed pipe ends the helper.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | 0x00100000, 0, pid) };
    if handle.is_null() {
        return EXIT_CHANGED;
    }
    let parent = Process(handle);
    if !crate::windows_control::process_user_sid(parent.0).is_ok_and(|actual| actual == *sid) {
        return EXIT_CHANGED;
    }
    let Ok(runtime) = runtime() else {
        return EXIT_INSTALL;
    };
    runtime.block_on(async {
        let Ok(mut server) = create_server(&broker_pipe_name(nonce), sid) else { return EXIT_INSTALL; };
        if !matches!(timeout(CONNECT_WAIT, server.connect()).await, Ok(Ok(()))) { return EXIT_CHANGED; }
        let mut actual = 0;
        if unsafe { GetNamedPipeClientProcessId(server.as_raw_handle(), &mut actual) } == 0 || actual != pid || unsafe { WaitForSingleObject(parent.0, 0) } == WAIT_OBJECT_0 { return EXIT_CHANGED; }
        if !matches!(timeout(IO_WAIT, read_line(&mut server)).await, Ok(Ok(line)) if line == "begin") { return EXIT_CHANGED; }
        if let Mode::Maintenance(op) = mode {
            if crate::windows_paths::reject_machine_path(&image).is_err() { return EXIT_CHANGED; }
            if wait_for_activation(&mut server, || unsafe { WaitForSingleObject(parent.0, 0) == WAIT_TIMEOUT }).await.is_err() { return 42; }
            let pin = match maintenance::preview(op, image_hash) {
                Ok(pin) => pin,
                Err(code) => { let _ = write_line(&mut server, &format!("error {code}")).await; return code; }
            };
            let review = format!("maintenance {}", hex(pin));
            if write_line(&mut server, &review).await.is_err() { return EXIT_CHANGED; }
            loop {
                if unsafe { WaitForSingleObject(parent.0, 0) } != WAIT_TIMEOUT { return 0; }
                let line = match timeout(Duration::from_secs(15), read_line(&mut server)).await {
                    Ok(Ok(line)) => line, _ => return 0,
                };
                if line == "status" {
                    if write_line(&mut server, &review).await.is_err() { return 0; }
                    continue;
                }
                if line.strip_prefix("commit ").and_then(digest) != Some(pin)
                    || unsafe { WaitForSingleObject(parent.0, 0) } != WAIT_TIMEOUT
                { return EXIT_CHANGED; }
                let code = maintenance::commit(op, pin, image_hash, &executable);
                let response = if code == 0 { "maintenance done".into() } else { format!("error {code}") };
                let _ = write_line(&mut server, &response).await;
                return code;
            }
        }
        let initial = async {
            if mode == Mode::Manage {
                let policy = installation::root().map_err(|_| EXIT_INSTALL)?.join("anti-dpi.toml");
                wait_for_activation(&mut server, || unsafe {
                    WaitForSingleObject(parent.0, 0) == WAIT_TIMEOUT
                }).await.map_err(|_| 42u32)?;
                return Ok((policy, management_binding().await, None));
            }
            let source = source.as_ref().ok_or(EXIT_CHANGED)?;
            let (_, bytes) = read_pinned(source, MAX_CONFIG).map_err(|_| EXIT_CHANGED)?;
            if hash(&bytes) != expected { return Err(EXIT_CHANGED); }
            let doc = parse_policy(&bytes).map_err(|_| EXIT_CHANGED)?;
            if !doc.anti_dpi.consent.direct_egress || doc.anti_dpi.resolver.is_none() { return Err(EXIT_CHANGED); }
            if mode != Mode::Existing {
                let verb = if mode == Mode::Repair { "tun-setup-repair" } else { "tun-setup" };
                let code = install_with_progress(&mut server, vec![verb.into(), encode_path(source).map_err(|_| EXIT_CHANGED)?, hex(expected), hex(image_hash)]).await?;
                if code != 0 { return Err(code); }
            }
            let (_, policy) = verify_installed(None).map_err(|_| EXIT_INSTALL)?;
            let (prior_bytes, installed) = {
                use std::io::Read as _;
                let mut pin = installation::protected(&policy, false).map_err(|_| EXIT_INSTALL)?;
                let mut bytes = Vec::new();
                (&mut pin).take(MAX_CONFIG + 1).read_to_end(&mut bytes).map_err(|_| EXIT_INSTALL)?;
                if bytes.len() as u64 > MAX_CONFIG { return Err(EXIT_INSTALL); }
                let doc = parse_policy(&bytes).map_err(|_| EXIT_INSTALL)?;
                (bytes, doc)
            };
            let normalized = protected_source(&doc, &installed, policy.parent().ok_or(EXIT_INSTALL)?).map_err(|_| 38u32)?;
            let state = service::ui_state(&policy).await;
            // Setup may have taken a long time. Require the exact live UI
            // session to authorize continuation before any policy write or
            // activation. A closed pipe, dead parent, or timeout is not consent.
            wait_for_activation(&mut server, || unsafe {
                WaitForSingleObject(parent.0, 0) == WAIT_TIMEOUT
            }).await.map_err(|_| 42u32)?;
            if state == UiState::Recovery {
                return Ok((policy, None, None));
            }
            if normalized != installed {
                // A portable editor can update an already installed, stopped
                // profile, but only within the same non-rollback lineage.
                // Repair must never silently replace the original policy.
                if mode != Mode::Existing || state != UiState::Disconnected
                    || installed.accepts_replacement(&normalized).is_err()
                    || normalized.prepare().is_err()
                    || normalized.save(&policy, Some(&prior_bytes)).is_err()
                { return Err(38); }
            }
            if unsafe { WaitForSingleObject(parent.0, 0) } != WAIT_TIMEOUT {
                return Err(42u32);
            }
            if !matches!(state, UiState::Disconnected | UiState::Connected) {
                return Err(EXIT_CONFLICT);
            }
            let connected = async {
                let candidate = Candidate::read(&policy).map_err(|_| EXIT_INSTALL)?;
                if candidate.document() != &normalized { return Err(38u32); }
                let reviewed_digest = candidate.digest();
                if state == UiState::Disconnected {
                    timeout(IO_WAIT, write_line(&mut server, "progress 60")).await
                        .map_err(|_| service::ConnectIssue::ControlPipe.code())?
                        .map_err(|_| service::ConnectIssue::ControlPipe.code())?;
                    start_installed(candidate).await.map_err(|error| {
                        service::ConnectIssue::from_error(&error)
                            .unwrap_or(service::ConnectIssue::Scm).code()
                    })?;
                }
                // Attaching is allowed only to the same reviewed installed policy.
                timeout(IO_WAIT, write_line(&mut server, "progress 61")).await
                    .map_err(|_| service::ConnectIssue::ControlPipe.code())?
                    .map_err(|_| service::ConnectIssue::ControlPipe.code())?;
                let live = Candidate::read(&policy).map_err(|_| EXIT_INSTALL)?;
                let handle = installation::ServiceHandle::open_for_status()
                    .map_err(|_| service::ConnectIssue::Scm.code())?;
                let line = service::ConnectIssue::ControlPipe.at(pipe::query(&handle, "status").await)
                    .map_err(|_| service::ConnectIssue::ControlPipe.code())?;
                let binding = pipe::connected_binding(&line)
                    .ok_or(service::ConnectIssue::ReadyBinding.code())?;
                reviewed_start_binding(reviewed_digest, live.digest(), binding).ok_or(38u32)
            }.await;
            match connected {
                Ok(binding) => Ok((policy, Some(binding), None)),
                Err(code) => Ok((policy, None, Some(code))),
            }
        }.await;
        let (policy, binding, failure) = match initial { Ok(value) => value, Err(code) => { let _ = write_line(&mut server, &format!("error {code}")).await; return code; } };
        let mut owned = binding;
        let state = observed_state(mode, &policy, owned).await;
        if let Some(code) = failure {
            // Keep the original refusal. Only a fresh, independent observation
            // of stopped/recovery state may accompany it. No binding is owned,
            // so release/apply cannot succeed on this path.
            if let Some(line) = startup_failure_line(code, &state) {
                if write_line(&mut server, &line).await.is_err() { return EXIT_CHANGED; }
                if state == "state disconnected" { return code; }
                // Retain the authenticated broker for explicit recovery only.
            } else {
                let _ = write_line(&mut server, &format!("error {code}")).await;
                return code;
            }
        } else if write_line(&mut server, &state).await.is_err() { return EXIT_CHANGED; }
        loop {
            if unsafe { WaitForSingleObject(parent.0, 0) } == WAIT_OBJECT_0 { return 0; }
            let line = match timeout(Duration::from_secs(15), read_line(&mut server)).await { Ok(Ok(line)) => line, _ => return 0 };
            let fields: Vec<_> = line.split(' ').collect();
            let response = match fields.as_slice() {
                ["status"] => observed_state(mode, &policy, owned).await,
                ["release", pin] => match digest(pin) {
                    Some(pin) if owned.is_some_and(|binding| pipe::confirm(binding) == pin) => {
                        if service::disconnect(Some(pin)).await.is_ok() {
                            owned = None;
                            observed_state(mode, &policy, owned).await
                        } else { "error 40".into() }
                    }
                    _ => "error 40".into(),
                },
                ["recover", pin] => match digest(pin) {
                    Some(pin) if observed_state(mode, &policy, owned).await == format!("state recovery {}", hex(pin)) => {
                        if crate::routing::windows_guard::recovery::review_or_release(Some(pin)).is_ok() {
                            owned = None;
                            // Exact native recovery is complete, even when
                            // the original service or policy is missing.
                            // The parent closes the management session and
                            // separately re-observes installation readiness.
                            "state disconnected".into()
                        } else { "error 40".into() }
                    }
                    _ => "error 40".into(),
                },
                ["apply", pin, expected] => match (digest(pin), digest(expected)) {
                    (Some(pin), Some(expected)) if mode != Mode::Manage && owned.is_some_and(|binding| pipe::confirm(binding) == pin) => {
                        let Some(source) = source.as_ref() else { return EXIT_CHANGED; };
                        match apply_saved(source, &policy, pin, expected).await {
                            Ok(binding) => {
                                // Authority follows only the exact reviewed policy.
                                owned = Some(binding);
                                observed_state(mode, &policy, owned).await
                            }
                            Err(_) => "error 41".into(),
                        }
                    }
                    _ => "error 41".into(),
                },
                _ => return EXIT_CHANGED,
            };
            if write_line(&mut server, &response).await.is_err() { return 0; }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn startup_never_attaches_to_policy_replaced_after_review() {
        let binding = Binding {
            instance: [1; 32],
            revision: 1,
            digest: [2; 32],
        };
        assert_eq!(
            reviewed_start_binding([2; 32], [2; 32], binding),
            Some(binding)
        );
        assert_eq!(reviewed_start_binding([2; 32], [3; 32], binding), None);
        let replacement = Binding {
            digest: [3; 32],
            revision: 2,
            ..binding
        };
        assert_eq!(reviewed_start_binding([2; 32], [3; 32], replacement), None);
        assert_eq!(reviewed_start_binding([2; 32], [2; 32], replacement), None);
    }

    #[test]
    fn external_attachment_requires_exact_policy_and_generation() {
        let binding = Binding {
            instance: [1; 32],
            revision: 3,
            digest: [2; 32],
        };
        let confirmation = pipe::confirm(binding);
        assert_eq!(
            verified_attachment(binding.digest, binding, confirmation),
            Some(binding)
        );
        assert_eq!(verified_attachment([9; 32], binding, confirmation), None);
        assert_eq!(verified_attachment(binding.digest, binding, [9; 32]), None);
        let line = attached_state(Some(binding), Some(binding)).unwrap();
        assert_eq!(
            parse_state(&line).unwrap(),
            (UiState::Connected, Some(confirmation), Some(3))
        );
        for replacement in [
            Binding {
                instance: [4; 32],
                ..binding
            },
            Binding {
                revision: 4,
                ..binding
            },
            Binding {
                digest: [4; 32],
                ..binding
            },
        ] {
            assert!(attached_state(Some(binding), Some(replacement)).is_none());
        }
        assert!(attached_state(None, Some(binding)).is_none());
        assert!(attached_state(Some(binding), None).is_none());
    }

    #[test]
    fn optional_metrics_never_claim_disconnected_or_invalid_counts() {
        let connected = format!("state connected {} 2", hex([1; 32]));
        assert!(observation(&connected).unwrap().3.is_none());
        assert_eq!(
            observation(&format!(
                "{connected} metrics 2 4 1 3 192 2 128 1 2 3 4 5 6"
            ))
            .unwrap()
            .3,
            Some(TunCounters {
                active: 2,
                created: 4,
                rejected: 1,
                received_packets: 3,
                received_bytes: 192,
                injected_packets: 2,
                injected_bytes: 128,
                strategy_prepared: [1, 2, 3, 4, 5, 6],
            })
        );
        for bad in [
            "state disconnected metrics 0 0 0 0 0 0 0 0 0 0 0 0 0".into(),
            format!("{connected} metrics 4 2 1 0 0 0 0 0 0 0 0 0 0"),
            format!("{connected} metrics 0 0 0 0 0 0 0 0 0 0 0 0 0 extra"),
        ] {
            assert!(observation(&bad).is_err());
        }
        let view = Mutex::new(BrokerView::default());
        set_view(&view, UiState::Connected, Some([1; 32]), Some(2), None);
        set_observation_metrics(&view, Some(TunCounters::default()));
        assert!(view.lock().unwrap().counters().is_some());
        set_view(&view, UiState::Recovery, None, None, None);
        assert!(view.lock().unwrap().counters().is_none());
    }

    #[test]
    fn broker_failure_notices_keep_numeric_code_and_recovery_guidance() {
        for code in [10, 11, 12, 38, 39, 40, 41, 42, 43, 999] {
            let notice = operation_error(code);
            assert!(notice.starts_with(&format!("TUN-{code}:")));
            assert!(notice.contains("F8"));
        }
        assert!(operation_error(40).contains("заблокированной"));
        assert!(operation_error(42).contains("отменена"));
    }

    #[test]
    fn maintenance_modes_are_separate_from_activation_and_management() {
        for op in [
            MaintenanceOperation::Update,
            MaintenanceOperation::Uninstall,
            MaintenanceOperation::Reinstall,
        ] {
            let mode = Mode::Maintenance(op);
            assert!(Mode::parse(mode.token()) == Some(mode));
            assert!(reviewed_source(mode, "-", [0; 32]).unwrap().is_none());
            assert!(reviewed_source(mode, "-", [1; 32]).is_err());
            assert!(reviewed_source(mode, "YQ", [0; 32]).is_err());
        }
        assert!(Mode::parse("unregister").is_none());
    }
    #[test]
    fn management_wire_form_cannot_carry_a_connect_policy() {
        assert!(matches!(Mode::parse("manage"), Some(Mode::Manage)));
        assert!(reviewed_source(Mode::Manage, "-", [0; 32])
            .unwrap()
            .is_none());
        assert!(reviewed_source(Mode::Manage, "-", [1; 32]).is_err());
        assert!(reviewed_source(Mode::Manage, "YQ", [0; 32]).is_err());
        for mode in [Mode::Install, Mode::Repair, Mode::Existing] {
            assert!(reviewed_source(mode, "-", [0; 32]).is_err());
            assert!(reviewed_source(mode, "-", [1; 32]).is_err());
        }
    }

    #[test]
    fn deadlines_preserve_phase_without_claiming_rollback() {
        let gate = ActivationGate::default();
        assert_eq!(BrokerDeadline::initial(&gate), BrokerDeadline::Preparation);
        assert!(gate.commit());
        assert_eq!(BrokerDeadline::initial(&gate), BrokerDeadline::Activation);
        for (deadline, code) in [
            (BrokerDeadline::Handshake, 55),
            (BrokerDeadline::Preparation, 56),
            (BrokerDeadline::Activation, 57),
            (BrokerDeadline::Mutation, 58),
            (BrokerDeadline::Observation, 59),
        ] {
            let error = deadline.error();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            let message = broker_failure(&error);
            assert!(message.contains(&format!("TUN-{code}:")));
            assert!(message.contains("F8"));
        }
        let message = broker_failure(&io::Error::other("SECRET_PROVIDER_DETAIL"));
        assert!(!message.contains("SECRET_PROVIDER_DETAIL"));
        assert!(message.contains("F8"));
    }

    #[test]
    fn completed_broker_preserves_terminal_failure_and_cannot_attest_live_state() {
        for terminal in [
            UiState::Unknown,
            UiState::Disconnected,
            UiState::Connected,
            UiState::Preparing,
        ] {
            let view = Arc::new(Mutex::new(BrokerView::default()));
            let target = view.clone();
            let (requests, _receiver) = mpsc::sync_channel(1);
            let thread = thread::spawn(move || {
                set_view(
                    &target,
                    terminal,
                    Some([7; 32]),
                    Some(9),
                    Some("terminal observation".into()),
                );
            });
            let broker = Broker {
                view,
                requests,
                pending: Arc::new(AtomicBool::new(false)),
                activation: Arc::new(ActivationGate::default()),
                management: false,
                maintenance: None,
                thread,
            };
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while !broker.finished() {
                assert!(std::time::Instant::now() < deadline);
                thread::sleep(Duration::from_millis(1));
            }
            let (view, finished) = broker.poll_snapshot();
            assert!(finished);
            assert!(view.release.is_none());
            assert!(view.revision.is_none());
            if matches!(terminal, UiState::Connected | UiState::Preparing) {
                assert_eq!(view.state, UiState::Unknown);
                assert!(view.notice.contains("F8"));
            } else {
                assert_eq!(view.state, terminal);
                assert_eq!(view.notice, "terminal observation");
            }
        }
    }

    #[test]
    fn cancellation_and_activation_are_mutually_exclusive() {
        let cancelled = ActivationGate::default();
        assert!(cancelled.cancel());
        assert!(cancelled.cancelled());
        assert!(!cancelled.commit());
        assert!(!cancelled.cancel());

        let committed = ActivationGate::default();
        assert!(committed.commit());
        assert!(!committed.cancel());
        assert!(!committed.cancelled());
        assert!(!committed.commit());
    }

    #[test]
    fn initial_exchange_requires_live_ui_and_exact_activation() {
        runtime().unwrap().block_on(async {
            for (cancel, disconnected, expected) in [
                (false, false, "state disconnected"),
                (true, false, "error 42"),
                (false, true, "error 42"),
            ] {
                let (client, server) = tokio::io::duplex(128);
                let (sender, receiver) = mpsc::sync_channel(1);
                let sender = if disconnected {
                    drop(sender);
                    None
                } else {
                    Some(sender)
                };
                let gate = ActivationGate::default();
                if cancel {
                    assert!(gate.cancel());
                }
                let (response, authorized) = tokio::join!(
                    async {
                        let mut client = client;
                        initial_response(&mut client, &receiver, &gate, |_| {}).await
                    },
                    async {
                        let mut server = server;
                        let allowed = wait_for_activation(&mut server, || true).await.is_ok();
                        if allowed {
                            write_line(&mut server, "state disconnected").await.unwrap();
                        }
                        allowed
                    }
                );
                assert_eq!(response.unwrap(), expected);
                assert_eq!(authorized, !cancel && !disconnected);
                drop(sender);
            }
        });
    }

    #[test]
    fn startup_failure_accepts_only_independent_recovery_or_stopped_evidence() {
        let pin = hex([7; 32]);
        let recovery = format!("state recovery {pin}");
        for code in [EXIT_INSTALL, 38, 44, 46, 49, 52, 54] {
            for state in ["state disconnected", "state recovery", recovery.as_str()] {
                let line = startup_failure_line(code, state).unwrap();
                assert_eq!(startup_failure(&line).unwrap(), Some((code, state)));
                let (state, _, revision) = parse_state(state).unwrap();
                assert!(matches!(state, UiState::Recovery | UiState::Disconnected));
                assert!(revision.is_none());
            }
        }
        for state in [
            "state unknown".into(),
            "state preparing".into(),
            "state stopping".into(),
            format!("state connected {pin} 1"),
            format!("state recovery {pin} extra"),
        ] {
            assert!(startup_failure_line(52, &state).is_none());
        }
        for code in [0, 39, 42, 55, 999] {
            assert!(startup_failure_line(code, "state recovery").is_none());
        }
        assert!(startup_failure("failed 052 state recovery").is_err());
    }

    #[test]
    fn failed_start_recovery_requires_current_explicit_confirmation() {
        let view = Arc::new(Mutex::new(BrokerView::default()));
        let (requests, receiver) = mpsc::sync_channel(1);
        let broker = Broker {
            view: view.clone(),
            requests,
            pending: Arc::new(AtomicBool::new(false)),
            activation: Arc::new(ActivationGate::default()),
            management: false,
            maintenance: None,
            thread: thread::spawn(|| {}),
        };
        let pin = [7; 32];
        set_view(
            &view,
            UiState::Recovery,
            None,
            None,
            Some(operation_error(52)),
        );
        assert!(broker.recover(pin).is_err());
        assert!(receiver.try_recv().is_err());
        set_view(&view, UiState::Recovery, Some(pin), None, None);
        assert!(broker.disconnect(pin).is_err());
        assert!(broker.recover([8; 32]).is_err());
        assert!(receiver.try_recv().is_err());
        broker.recover(pin).unwrap();
        assert!(matches!(receiver.try_recv(), Ok(Request::Recover(value)) if value == pin));
        assert!(broker.recover(pin).is_err());
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn reviewed_start_exchanges_success_or_recovery_only_after_activation() {
        runtime().unwrap().block_on(async {
            let pin = hex([7; 32]);
            let connected = format!("state connected {pin} 1");
            let recovery = format!("state recovery {pin}");
            let failure = startup_failure_line(52, &recovery).unwrap();
            for response in [connected.as_str(), failure.as_str()] {
                let (mut client, mut server) = tokio::io::duplex(512);
                let (_sender, receiver) = mpsc::sync_channel(1);
                let gate = ActivationGate::default();
                let mut phases = Vec::new();
                let (result, ()) = tokio::join!(
                    initial_response(&mut client, &receiver, &gate, |phase| phases.push(phase)),
                    async {
                        write_line(&mut server, "progress 20").await.unwrap();
                        wait_for_activation(&mut server, || true).await.unwrap();
                        write_line(&mut server, "progress 60").await.unwrap();
                        write_line(&mut server, response).await.unwrap();
                    }
                );
                let result = result.unwrap();
                assert!(gate.committed());
                assert_eq!(phases, vec![20, 60]);
                assert_eq!(result, response);
                if let Some((code, state)) = startup_failure(&result).unwrap() {
                    assert_eq!(code, 52);
                    assert_eq!(
                        parse_state(state).unwrap(),
                        (UiState::Recovery, Some([7; 32]), None)
                    );
                } else {
                    assert_eq!(
                        parse_state(&result).unwrap(),
                        (UiState::Connected, Some([7; 32]), Some(1))
                    );
                }
            }
        });
    }

    #[test]
    fn post_activation_progress_is_not_a_ready_state() {
        runtime().unwrap().block_on(async {
            let (mut client, mut server) = tokio::io::duplex(128);
            let (_sender, receiver) = mpsc::sync_channel(1);
            let gate = ActivationGate::default();
            let mut phases = Vec::new();
            let (response, ()) = tokio::join!(
                initial_response(&mut client, &receiver, &gate, |phase| phases.push(phase)),
                async {
                    wait_for_activation(&mut server, || true).await.unwrap();
                    write_line(&mut server, "progress 60").await.unwrap();
                    write_line(&mut server, "progress 61").await.unwrap();
                    write_line(&mut server, "error 52").await.unwrap();
                }
            );
            assert_eq!(phases, vec![60, 61]);
            assert_eq!(response.unwrap(), "error 52");
            assert!(operation_error(52).contains("Wintun"));
        });
    }

    #[test]
    fn progress_is_typed_and_does_not_authorize_activation() {
        runtime().unwrap().block_on(async {
            let (mut client, mut server) = tokio::io::duplex(128);
            let (_sender, receiver) = mpsc::sync_channel(1);
            let gate = ActivationGate::default();
            write_line(&mut server, "progress 21").await.unwrap();
            write_line(&mut server, "progress 37").await.unwrap();
            write_line(&mut server, "progress 99").await.unwrap();
            let mut phases = Vec::new();
            assert!(
                initial_response(&mut client, &receiver, &gate, |phase| phases.push(phase))
                    .await
                    .is_err()
            );
            assert_eq!(phases, vec![21, 37]);
            assert!(gate.cancel());
        });
    }

    #[test]
    fn initial_exchange_rejects_unsolicited_state_and_dead_parent() {
        runtime().unwrap().block_on(async {
            let (mut client, mut server) = tokio::io::duplex(128);
            let (_sender, receiver) = mpsc::sync_channel(1);
            let gate = ActivationGate::default();
            write_line(&mut server, "state disconnected").await.unwrap();
            assert!(initial_response(&mut client, &receiver, &gate, |_| {})
                .await
                .is_err());
            assert!(gate.cancel());

            let (mut client, mut server) = tokio::io::duplex(128);
            let checks = std::cell::Cell::new(0);
            let ((), result) = tokio::join!(
                async {
                    assert_eq!(read_line(&mut client).await.unwrap(), "prepared");
                    write_line(&mut client, "activate").await.unwrap();
                },
                wait_for_activation(&mut server, || {
                    checks.set(checks.get() + 1);
                    checks.get() == 1
                })
            );
            assert!(result.is_err());
        });
    }

    #[test]
    fn broker_status_is_strict_and_never_promotes_unknown() {
        assert_eq!(parse_state("state unknown").unwrap().0, UiState::Unknown);
        assert!(parse_state("state connected bad 2").is_err());
        assert!(parse_state(&format!("state connected {} 0", hex([1; 32]))).is_err());
        let (state, pin, revision) =
            parse_state(&format!("state connected {} 2", hex([1; 32]))).unwrap();
        assert_eq!(
            (state, pin, revision),
            (UiState::Connected, Some([1; 32]), Some(2))
        );
        assert!(parse_state("state disconnected extra").is_err());
    }
}
