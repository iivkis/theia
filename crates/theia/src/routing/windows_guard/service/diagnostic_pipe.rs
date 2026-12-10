//! Separate bounded diagnostic IPC. Same local admin/SYSTEM ACL and SCM
//! PID verification as machine control. No apply, release or arbitrary path.
use super::super::identity::MACHINE_DIAGNOSTIC_PIPE;
use super::{denied, digest, hex, installation, pipe};
use crate::anti_dpi::{
    catalog::MAX_JOB_DOMAINS,
    diagnostic::{
        column_by_id, CellResult, CellStatus, DiagnosticPath, Plan, Protocol, Reason, Report, Stage,
    },
    session::{Binding, Control, DiagnosticUpdate},
};
use serde::{Deserialize, Serialize};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::windows::named_pipe::NamedPipeServer,
    time::{timeout, Instant},
};

const REQUEST_LIMIT: usize = 18 * 1024;
const FRAME_LIMIT: usize = 1024 * 1024;
const IO: Duration = Duration::from_secs(3);
const JOB: Duration =
    crate::anti_dpi::diagnostic::JOB_BUDGET.saturating_add(Duration::from_secs(5));

const CONFIRM_TTL: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DiagnosticTicket {
    pub(crate) binding: Binding,
    pub(crate) token: [u8; 32],
}

struct PendingConfirmation {
    ticket: DiagnosticTicket,
    plan: [u8; 32],
    expires: Instant,
}

impl PendingConfirmation {
    fn issue(binding: Binding, plan: [u8; 32]) -> io::Result<Self> {
        use ring::rand::{SecureRandom, SystemRandom};
        let mut token = [0; 32];
        SystemRandom::new().fill(&mut token).map_err(|_| denied())?;
        if token == [0; 32] {
            return Err(denied());
        }
        Ok(Self {
            ticket: DiagnosticTicket { binding, token },
            plan,
            expires: Instant::now() + CONFIRM_TTL,
        })
    }

    fn consume(
        pending: &mut Option<Self>,
        ticket: DiagnosticTicket,
        plan: [u8; 32],
    ) -> io::Result<()> {
        if !pending.as_ref().is_some_and(|entry| {
            entry.ticket == ticket && entry.plan == plan && Instant::now() < entry.expires
        }) {
            return Err(denied());
        }
        // Consume before queueing any operation. A rejected or cancelled
        // job also requires a fresh preview and explicit confirmation.
        *pending = None;
        Ok(())
    }
}

fn binding_digest(binding: Binding, plan: [u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"theia/anti-dpi/native-diagnostic/v1\0");
    hash.update(binding.instance);
    hash.update(binding.revision.to_be_bytes());
    hash.update(binding.digest);
    hash.update(plan);
    hash.finalize().into()
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operation {
    Preview,
    Diagnose,
}

fn parse(line: &str) -> Option<(Operation, Binding, [u8; 32], Vec<String>)> {
    let mut fields = line.split(' ');
    let operation = match fields.next()? {
        "preview" => Operation::Preview,
        "diagnose" => Operation::Diagnose,
        _ => return None,
    };
    let binding = pipe::parse_binding(fields.next()?, fields.next()?, fields.next()?)?;
    let pin = digest(fields.next()?)?;
    let hosts = fields
        .next()?
        .split(',')
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if fields.next().is_some()
        || hosts.is_empty()
        || hosts.len() > MAX_JOB_DOMAINS
        || hosts.iter().any(|host| {
            host.is_empty()
                || host == "all"
                || host.len() > 253
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        })
    {
        return None;
    }
    Some((operation, binding, pin, hosts))
}
async fn line(input: &mut (impl AsyncRead + Unpin)) -> io::Result<String> {
    let mut bytes = Vec::new();
    while bytes.len() < REQUEST_LIMIT {
        let b = input.read_u8().await?;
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
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCell {
    domain: String,
    protocol: Protocol,
    strategy_id: String,
    path: DiagnosticPath,
    status: CellStatus,
    network: Stage,
    tls: Stage,
    application: Stage,
    reason: Reason,
    actual_modification: Option<bool>,
    http_status: Option<u16>,
    duration_ms: u64,
    attempts: u8,
    endpoint: Option<SocketAddr>,
    source: Option<IpAddr>,
    policy_action: Option<crate::anti_dpi::Decision>,
    stale: bool,
}
impl TryFrom<CellResult> for WireCell {
    type Error = io::Error;
    fn try_from(cell: CellResult) -> io::Result<Self> {
        let column = column_by_id(cell.strategy_id).ok_or_else(denied)?;
        if column.protocol() != cell.protocol {
            return Err(denied());
        }
        Ok(Self {
            domain: cell.domain,
            protocol: cell.protocol,
            strategy_id: cell.strategy_id.into(),
            path: cell.path,
            status: cell.status,
            network: cell.network,
            tls: cell.tls,
            application: cell.application,
            reason: cell.reason,
            actual_modification: cell.actual_modification,
            http_status: cell.http_status,
            duration_ms: u64::try_from(cell.duration_ms).map_err(|_| denied())?,
            attempts: cell.attempts,
            endpoint: cell.endpoint,
            source: cell.source,
            policy_action: cell.policy_action,
            stale: cell.stale,
        })
    }
}
impl TryFrom<WireCell> for CellResult {
    type Error = io::Error;
    fn try_from(cell: WireCell) -> io::Result<Self> {
        let column = column_by_id(&cell.strategy_id).ok_or_else(denied)?;
        if column.protocol() != cell.protocol {
            return Err(denied());
        }
        let strategy_id = column.id();
        Ok(Self {
            domain: cell.domain,
            protocol: cell.protocol,
            strategy_id,
            path: cell.path,
            status: cell.status,
            network: cell.network,
            tls: cell.tls,
            application: cell.application,
            reason: cell.reason,
            actual_modification: cell.actual_modification,
            http_status: cell.http_status,
            duration_ms: u128::from(cell.duration_ms),
            attempts: cell.attempts,
            endpoint: cell.endpoint,
            source: cell.source,
            policy_action: cell.policy_action,
            stale: cell.stale,
        })
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cells {
    cells: Vec<WireCell>,
}
async fn send_frame(
    out: &mut (impl AsyncWrite + Unpin),
    done: bool,
    cells: Vec<CellResult>,
) -> io::Result<()> {
    let cells = cells
        .into_iter()
        .map(WireCell::try_from)
        .collect::<io::Result<Vec<_>>>()?;
    let text = toml::to_string(&Cells { cells }).map_err(|_| denied())?;
    if text.len() > FRAME_LIMIT {
        return Err(denied());
    }
    timeout(IO, async {
        out.write_u8(if done { 2 } else { 1 }).await?;
        out.write_u32(text.len() as u32).await?;
        out.write_all(text.as_bytes()).await?;
        out.flush().await
    })
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
}
async fn frame(input: &mut (impl AsyncRead + Unpin)) -> io::Result<(bool, Vec<CellResult>)> {
    let kind = input.read_u8().await?;
    if !matches!(kind, 1 | 2) {
        return Err(denied());
    }
    let n = input.read_u32().await? as usize;
    if n == 0 || n > FRAME_LIMIT {
        return Err(denied());
    }
    let mut bytes = vec![0; n];
    input.read_exact(&mut bytes).await?;
    let value: Cells =
        toml::from_str(std::str::from_utf8(&bytes).map_err(|_| denied())?).map_err(|_| denied())?;
    let cells = value
        .cells
        .into_iter()
        .map(CellResult::try_from)
        .collect::<io::Result<Vec<_>>>()?;
    Ok((kind == 2, cells))
}
struct Cancel(Arc<AtomicBool>);
impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}
async fn serve_job<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    control: &Control,
    path: &Path,
    pending: &mut Option<PendingConfirmation>,
) -> io::Result<()> {
    let (mut input, mut out) = tokio::io::split(stream);
    let request = timeout(IO, line(&mut input))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    let (operation, binding, pin, hosts) = parse(&request).ok_or_else(denied)?;
    if !control.matches(binding) {
        return Err(denied());
    }
    // Privileged reader accepts only the protected installation's policy and
    // sibling overlay; no path or endpoint address crosses the boundary.
    let _policy = installation::protected(path, false)?;
    let overlay = path.with_file_name("anti-dpi-domains.toml");
    let overlay_guard = match std::fs::symlink_metadata(&overlay) {
        Ok(_) => Some(installation::protected(&overlay, false)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let plan = Plan::prepare_for(
        path,
        overlay_guard.as_ref().map(|_| overlay.as_path()),
        &hosts,
        DiagnosticPath::TunIngress,
    )
    .map_err(|_| denied())?;
    if plan.policy_digest() != binding.digest || !control.matches(binding) {
        return Err(denied());
    }
    if operation == Operation::Preview {
        if binding_digest(binding, plan.digest()) != pin {
            return Err(denied());
        }
        let confirmation = PendingConfirmation::issue(binding, plan.digest())?;
        let response = format!("{}\n", hex(confirmation.ticket.token));
        // At most one outstanding preview per owner. The preview has no
        // external network I/O and cannot enqueue a diagnostic job.
        *pending = Some(confirmation);
        return timeout(IO, out.write_all(response.as_bytes()))
            .await
            .map_err(|_| io::ErrorKind::TimedOut)?;
    }
    PendingConfirmation::consume(
        pending,
        DiagnosticTicket {
            binding,
            token: pin,
        },
        plan.digest(),
    )?;
    let cancel = Arc::new(AtomicBool::new(false));
    let _cancel = Cancel(cancel.clone());
    let (tx, rx) = mpsc::channel();
    control
        .diagnose_bound(binding, plan, cancel.clone(), tx)
        .map_err(|_| denied())?;
    timeout(JOB, async {
        let mut requested_cancel = false;
        loop {
            tokio::select! {
                biased;
                byte = input.read_u8() => {
                    if byte? != b'C' || requested_cancel { return Err(denied()); }
                    requested_cancel = true;
                    cancel.store(true,Ordering::Release);
                }
                _ = tokio::time::sleep(Duration::from_millis(20)) => {
                    match rx.try_recv() {
                        Ok(DiagnosticUpdate::Cells(cells)) => send_frame(&mut out,false,cells).await?,
                        Ok(DiagnosticUpdate::Done(Ok(report))) => {
                            send_frame(&mut out,true,report.cells).await?;
                            return Ok(());
                        }
                        Ok(DiagnosticUpdate::Done(Err(_))) | Err(mpsc::TryRecvError::Disconnected) => return Err(denied()),
                        Err(mpsc::TryRecvError::Empty) => {}
                    }
                }
            }
        }
    }).await.map_err(|_| io::ErrorKind::TimedOut)?
}
pub(super) struct Server {
    current: NamedPipeServer,
    control: Arc<Control>,
    path: PathBuf,
    pending: Option<PendingConfirmation>,
}
impl Server {
    pub(super) fn bind(control: Arc<Control>, path: PathBuf) -> io::Result<Self> {
        Ok(Self {
            current: pipe::create_named(MACHINE_DIAGNOSTIC_PIPE, true)?,
            control,
            path,
            pending: None,
        })
    }
    pub(super) async fn serve(mut self) -> io::Result<()> {
        loop {
            self.current.connect().await?;
            let fresh = pipe::create_named(MACHINE_DIAGNOSTIC_PIPE, false)?;
            let stream = std::mem::replace(&mut self.current, fresh);
            let _ = serve_job(stream, &self.control, &self.path, &mut self.pending).await;
        }
    }
}

pub(crate) async fn diagnostic_binding(path: &Path, plan: &Plan) -> io::Result<Binding> {
    installation::setup_policy(path)?;
    if plan.path() != DiagnosticPath::TunIngress {
        return Err(denied());
    }
    let service = installation::ServiceHandle::open_for_status()?;
    let binding =
        pipe::connected_binding(&pipe::query(&service, "status").await?).ok_or_else(denied)?;
    if binding.digest != plan.policy_digest() {
        return Err(denied());
    }
    Ok(binding)
}
pub(crate) async fn preview_diagnostic(path: &Path, plan: &Plan) -> io::Result<DiagnosticTicket> {
    let binding = diagnostic_binding(path, plan).await?;
    let service = installation::ServiceHandle::open_for_status()?;
    let mut client = pipe::verified_client(&service, MACHINE_DIAGNOSTIC_PIPE)?;
    let request = format!(
        "preview {} {} {} {} {}\n",
        hex(binding.instance),
        binding.revision,
        hex(binding.digest),
        hex(binding_digest(binding, plan.digest())),
        plan.hosts().join(",")
    );
    if request.len() >= REQUEST_LIMIT {
        return Err(denied());
    }
    timeout(IO, client.write_all(request.as_bytes()))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    let token = timeout(IO, line(&mut client))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    let token = digest(&token)
        .filter(|token| *token != [0; 32])
        .ok_or_else(denied)?;
    if diagnostic_binding(path, plan).await? != binding {
        return Err(denied());
    }
    Ok(DiagnosticTicket { binding, token })
}

fn same_cell(a: &CellResult, b: &CellResult) -> bool {
    a.domain == b.domain
        && a.protocol == b.protocol
        && a.strategy_id == b.strategy_id
        && a.path == DiagnosticPath::TunIngress
        && b.path == DiagnosticPath::TunIngress
}
async fn receive<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    plan: &Plan,
    ticket: DiagnosticTicket,
    cancel: &AtomicBool,
    mut progress: impl FnMut(Vec<CellResult>),
) -> io::Result<Report> {
    let binding = ticket.binding;
    let (mut input, mut out) = tokio::io::split(stream);
    let request = format!(
        "diagnose {} {} {} {} {}\n",
        hex(binding.instance),
        binding.revision,
        hex(binding.digest),
        hex(ticket.token),
        plan.hosts().join(",")
    );
    if request.len() >= REQUEST_LIMIT {
        return Err(denied());
    }
    if cancel.load(Ordering::Acquire) {
        return Err(denied());
    }
    timeout(IO, out.write_all(request.as_bytes()))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    let expected = plan
        .tun_cells()
        .into_iter()
        .map(|(_, cell)| cell)
        .collect::<Vec<_>>();
    let mut seen = 0usize;
    let mut cancel_sent = false;
    let mut cancel_deadline: Option<Instant> = None;
    timeout(JOB + IO, async {
        loop {
            let read = frame(&mut input);
            tokio::pin!(read);
            let (done,cells) = loop {
                tokio::select! {
                    biased;
                    result = &mut read => break result?,
                    _ = tokio::time::sleep(Duration::from_millis(20)) => {
                        if cancel.load(Ordering::Acquire) && !cancel_sent {
                            timeout(IO,out.write_u8(b'C')).await.map_err(|_| io::ErrorKind::TimedOut)??;
                            cancel_sent = true;
                            cancel_deadline = Some(Instant::now() + IO);
                        }
                        if cancel_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                            return Err(io::ErrorKind::TimedOut.into());
                        }
                    }
                }
            };
            if done {
                if cells.len() != expected.len() || !cells.iter().zip(&expected).all(|(a,b)| same_cell(a,b)) {
                    return Err(denied());
                }
                return Ok(plan.tun_report(cells));
            }
            if cells.is_empty() || seen + cells.len() > expected.len()
                || !cells.iter().zip(&expected[seen..]).all(|(a,b)| same_cell(a,b))
            { return Err(denied()); }
            seen += cells.len();
            progress(cells);
        }
    }).await.map_err(|_| io::ErrorKind::TimedOut)?
}
pub(crate) async fn run_diagnostic(
    path: &Path,
    plan: Plan,
    ticket: DiagnosticTicket,
    cancel: &AtomicBool,
    progress: impl FnMut(Vec<CellResult>),
) -> io::Result<Report> {
    if cancel.load(Ordering::Acquire) || diagnostic_binding(path, &plan).await? != ticket.binding {
        return Err(denied());
    }
    let service = installation::ServiceHandle::open_for_status()?;
    let client = pipe::verified_client(&service, MACHINE_DIAGNOSTIC_PIPE)?;
    receive(client, &plan, ticket, cancel, progress).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_binding_and_operation_only() {
        let binding = Binding {
            instance: [1; 32],
            revision: 3,
            digest: [2; 32],
        };
        let pin = binding_digest(binding, [4; 32]);
        let request = format!(
            "diagnose {} 3 {} {} www.youtube.com",
            hex(binding.instance),
            hex(binding.digest),
            hex(pin)
        );
        assert_eq!(parse(&request).unwrap().0, Operation::Diagnose);
        assert_eq!(parse(&request).unwrap().1, binding);
        assert_eq!(
            parse(&request.replace("diagnose", "preview")).unwrap().0,
            Operation::Preview
        );
        assert!(parse(&request.replace("diagnose", "release")).is_none());
        assert!(parse(&request.replace("www.youtube.com", "all")).is_none());
        assert!(parse(&format!("{request} arbitrary-path")).is_none());
        assert_ne!(
            pin,
            binding_digest(
                Binding {
                    revision: 4,
                    ..binding
                },
                [4; 32]
            )
        );
    }
    #[test]
    fn confirmation_is_single_use_bound_and_expires() {
        let binding = Binding {
            instance: [1; 32],
            revision: 3,
            digest: [2; 32],
        };
        let plan = [4; 32];
        let entry = PendingConfirmation::issue(binding, plan).unwrap();
        let ticket = entry.ticket;
        let mut pending = Some(entry);
        assert!(PendingConfirmation::consume(&mut pending, ticket, [5; 32]).is_err());
        let wrong = DiagnosticTicket {
            binding: Binding {
                revision: 4,
                ..binding
            },
            ..ticket
        };
        assert!(PendingConfirmation::consume(&mut pending, wrong, plan).is_err());
        assert!(PendingConfirmation::consume(&mut pending, ticket, plan).is_ok());
        assert!(PendingConfirmation::consume(&mut pending, ticket, plan).is_err());
        let entry = PendingConfirmation::issue(binding, plan).unwrap();
        let expired = entry.ticket;
        let mut pending = Some(PendingConfirmation {
            expires: Instant::now(),
            ..entry
        });
        assert!(PendingConfirmation::consume(&mut pending, expired, plan).is_err());
    }

    #[tokio::test]
    async fn framed_report_roundtrips_typed_results_without_network() {
        let cell = CellResult {
            domain: "www.youtube.com".into(),
            protocol: Protocol::TcpHttps,
            strategy_id: "tcp_header",
            path: DiagnosticPath::TunIngress,
            status: CellStatus::DnsError,
            network: Stage::NotRun,
            tls: Stage::NotRun,
            application: Stage::NotRun,
            reason: Reason::Dns(crate::anti_dpi::dns::DnsError::Timeout),
            actual_modification: None,
            http_status: None,
            duration_ms: 17,
            attempts: 0,
            endpoint: None,
            source: None,
            policy_action: None,
            stale: false,
        };
        let mut wrong = cell.clone();
        wrong.protocol = Protocol::QuicV1;
        assert!(WireCell::try_from(wrong).is_err());
        let mut wrong = cell.clone();
        wrong.strategy_id = "stun_plain";
        assert!(WireCell::try_from(wrong).is_err());
        let mut wire = WireCell::try_from(cell.clone()).unwrap();
        wire.protocol = Protocol::QuicV2;
        assert!(CellResult::try_from(wire).is_err());
        let mut wire = WireCell::try_from(cell.clone()).unwrap();
        wire.strategy_id = "stun_fingerprint".into();
        assert!(CellResult::try_from(wire).is_err());
        let mut wire = WireCell::try_from(cell.clone()).unwrap();
        wire.strategy_id = "unknown".into();
        assert!(CellResult::try_from(wire).is_err());

        let (mut a, mut b) = tokio::io::duplex(8192);
        let (sent, got) = tokio::join!(send_frame(&mut a, true, vec![cell.clone()]), frame(&mut b));
        sent.unwrap();
        assert_eq!(got.unwrap(), (true, vec![cell.clone()]));
        let mut available = cell;
        available.reason = Reason::None;
        available.status = CellStatus::Available;
        available.actual_modification = Some(true);
        available.endpoint = Some("1.1.1.1:443".parse().unwrap());
        available.source = Some("192.0.2.1".parse().unwrap());
        available.policy_action = Some(crate::anti_dpi::Decision::Modify);
        let (mut a, mut b) = tokio::io::duplex(8192);
        let (sent, got) = tokio::join!(
            send_frame(&mut a, true, vec![available.clone()]),
            frame(&mut b)
        );
        sent.unwrap();
        assert_eq!(got.unwrap(), (true, vec![available]));
    }
}
