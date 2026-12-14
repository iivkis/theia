//! The single native L3 actor. Only this actor touches the packet ring,
//! smoltcp sockets or durable virtual DNS store. Worker futures use the
//! ordinary shared relay and scoped carrier registrar, never SOCKS hops.
use super::*;
use crate::routing::{
    tcp_pump::{PumpError, TcpPump, TCP_PIPE_BYTES as PIPE},
    tun_ledger::{dns::TcpFramer, store::Store},
    tun_stack::{
        flow_stack::{Error as StackError, FlowId, FlowStack, Ingress, OutputMeta, Read, Tuple},
        PacketRing, MTU,
    },
};
use tokio::{sync::oneshot, task::JoinHandle};
const TICK: Duration = Duration::from_millis(5);
const WORK: usize = 32;
const COOPERATIVE_BATCH: usize = 4;
// Native calls are synchronous and can individually exceed this quantum.
// Do not start another ring operation in the same drain after it expires.
// Unconsumed input stays in Wintun; output retains its exact stack ticket.
const RING_QUANTUM: Duration = Duration::from_millis(25);

fn ring_quantum_exhausted(attempts: usize, elapsed: Duration) -> bool {
    attempts != 0 && elapsed >= RING_QUANTUM
}

fn elapsed_millis(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

// A native Guard readback can be synchronous and expensive. On the
// service owner thread, let control and ready work progress between
// small batches, never between authorization and a ring syscall.
// Disconnect can be accepted by the control future during any yield.
// Return to the ordinary retirement path before another liveness check
// or ring operation; a genuine Guard/stack/ring error still propagates.
async fn cooperate(index: usize, control: &Control) -> bool {
    if index != 0 && index.is_multiple_of(COOPERATIVE_BATCH) {
        tokio::task::yield_now().await;
    }
    !control.stop.load(Ordering::Acquire)
}

// The stack returns ascending incarnation IDs. Freeze each sweep's upper
// bound, so even continuous arrival/retirement of newer flows cannot keep
// the cursor from wrapping. One ready reply and one ready input leave
// at least two fair slots; neither direction can consume the other's slot.
#[derive(Default)]
struct FlowSchedule {
    cursor: u64,
    ceiling: u64,
    dns_reply_turn: bool,
}

impl FlowSchedule {
    fn batch<T: Copy + PartialEq>(
        &mut self,
        ids: &[T],
        preferred: impl IntoIterator<Item = T>,
        incarnation: impl Fn(T) -> u64,
    ) -> Vec<T> {
        let mut batch = Vec::with_capacity(COOPERATIVE_BATCH);
        for id in preferred.into_iter().filter(|id| ids.contains(id)).take(2) {
            if !batch.contains(&id) {
                batch.push(id);
            }
        }
        let mut start = ids.partition_point(|id| incarnation(*id) <= self.cursor);
        let mut end = ids.partition_point(|id| incarnation(*id) <= self.ceiling);
        if start >= end {
            self.cursor = 0;
            self.ceiling = ids.last().copied().map(&incarnation).unwrap_or(0);
            start = 0;
            end = ids.len();
        }
        for id in ids[start..end].iter().copied() {
            self.cursor = incarnation(id);
            if !batch.contains(&id) {
                batch.push(id);
            }
            if batch.len() == COOPERATIVE_BATCH {
                break;
            }
        }
        batch
    }
}

// Equal-priority ready work is served oldest-first, not newest-arrival
// first. Idle flows use the fair sweep; no extra authorization is granted.
fn preferred_ready<T: Copy>(
    ready: impl Iterator<Item = (T, u8, Instant)>,
    dns_reply_turn: &mut bool,
) -> [Option<T>; 2] {
    let mut selected: [Option<(T, Instant)>; 3] = [None, None, None];
    for (id, priority, last_served) in ready {
        let slot = match priority {
            2 => &mut selected[0],
            1 => &mut selected[1],
            3 => &mut selected[2],
            _ => continue,
        };
        // Match max_by_key's last-on-tie behavior for each priority.
        if slot.is_none_or(|(_, previous)| last_served <= previous) {
            *slot = Some((id, last_served));
        }
    }
    let [data, input, dns] = selected.map(|slot| slot.map(|(id, _)| id));
    // DNS and user replies share one reserved slot, alternating only
    // when both classes have work. Preserve one input and two fair slots.
    let reply = match (data, dns) {
        (Some(data), Some(dns)) => {
            let chosen = if *dns_reply_turn { dns } else { data };
            *dns_reply_turn = !*dns_reply_turn;
            Some(chosen)
        }
        (data, dns) => data.or(dns),
    };
    [reply, input]
}

const IDLE: Duration = Duration::from_secs(60);
const DNS_IDLE: Duration = Duration::from_secs(15);

#[derive(Clone, Copy)]
pub(super) struct Capture {
    pub interface: u32,
    pub source4: IpAddr,
    pub source6: IpAddr,
    pub dns4: IpAddr,
    pub dns6: IpAddr,
}
impl Capture {
    fn valid(self) -> bool {
        self.interface != 0
            && self.source4.is_ipv4()
            && self.dns4.is_ipv4()
            && self.source6.is_ipv6()
            && self.dns6.is_ipv6()
            && self.source4 != self.dns4
            && self.source6 != self.dns6
            && [self.source4, self.source6, self.dns4, self.dns6]
                .iter()
                .all(|ip| {
                    !ip.is_unspecified()
                        && !ip.is_multicast()
                        && !ip.is_loopback()
                        && !matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
                })
    }
    fn key(self, tuple: Tuple) -> FlowKey {
        use crate::routing::tun_stack::flow_stack::Transport as L3;
        FlowKey {
            source: tuple.source,
            destination: tuple.destination,
            transport: match tuple.transport {
                L3::Tcp => Transport::Tcp,
                L3::Udp => Transport::Udp,
            },
            interface: self.interface,
        }
    }
    fn resolver(self, key: FlowKey) -> Option<IpAddr> {
        let ip = key.destination.ip();
        (key.destination.port() == 53 && (ip == self.dns4 || ip == self.dns6)).then_some(ip)
    }
}

type Worker<T> = JoinHandle<Result<T, ClientError>>;

fn spawn_scoped<T: Send + 'static>(
    registrar: &Arc<dyn carrier_socket::Registrar>,
    cancellation: &FlowCancellation,
    operation: impl std::future::Future<Output = Result<T, ClientError>> + Send + 'static,
) -> Worker<T> {
    let registrar = registrar.clone();
    let cancellation = cancellation.clone();
    tokio::spawn(async move {
        cancellation
            .guard(carrier_socket::scope(Some(registrar), operation))
            .await
    })
}
fn stack_error(_: StackError) -> ClientError {
    ClientError::Protocol
}

async fn completed<T>(task: &mut Option<Worker<T>>) -> Result<Option<T>, ClientError> {
    if !task.as_ref().is_some_and(JoinHandle::is_finished) {
        return Ok(None);
    }
    let task = task.take().ok_or_else(denied)?;
    task.await.map_err(|_| ClientError::Io)?.map(Some)
}
// Keep ownership across timeout/cancellation of the cleanup future.
// Only a successful join (including confirmed task cancellation) consumes
// the handle. A failed cleanup must never authorize platform release.
async fn cancel<T>(task: &mut Option<JoinHandle<T>>) -> Result<(), ClientError> {
    if let Some(worker) = task.as_mut() {
        worker.abort();
        let result = timeout(Duration::from_secs(2), worker)
            .await
            .map_err(|_| ClientError::Timeout)?;
        task.take();
        if result.is_err_and(|error| !error.is_cancelled()) {
            return Err(ClientError::Io);
        }
    }
    Ok(())
}
fn abort<T>(task: &Option<Worker<T>>) {
    if let Some(task) = task {
        task.abort();
    }
}

struct TcpJob {
    task: Option<Worker<()>>,
    ready: oneshot::Receiver<NativeTcpPermit>,
    permit: Option<NativeTcpPermit>,
    pump: TcpPump,
    created_at: Instant,
    finished: Option<Instant>,
}
impl Drop for TcpJob {
    fn drop(&mut self) {
        if let Some(permit) = &self.permit {
            permit.retire();
        }
        abort(&self.task);
    }
}
// A pending return chunk belongs to the reply slot, not the input
// slot. Only promote it when the admitted socket can accept bytes.
fn tcp_reply_ready(read_wake: bool, down_empty: bool, eof: bool, capacity: bool) -> bool {
    if down_empty {
        read_wake && !eof
    } else {
        capacity
    }
}

fn tcp_permit_ready<T>(ready: &oneshot::Receiver<T>, admitted: bool) -> bool {
    !admitted && !ready.is_empty()
}

impl TcpJob {
    fn step(
        &mut self,
        stack: &mut FlowStack,
        id: FlowId,
        key: FlowKey,
        path: &mut PathEvidence,
    ) -> Result<(), ClientError> {
        if self.permit.is_none() {
            match self.ready.try_recv() {
                Ok(permit) => {
                    permit.admit(key, id.incarnation())?;
                    stack.admit(id).map_err(stack_error)?;
                    self.permit = Some(permit);
                }
                Err(oneshot::error::TryRecvError::Empty) => return Ok(()),
                Err(oneshot::error::TryRecvError::Closed) => return Err(denied()),
            }
        }
        let permit = self.permit.as_ref().ok_or_else(denied)?;
        permit.admit(key, id.incarnation())?;
        self.pump_admitted(stack, id, path)
    }

    // The production permit is checked in step before entering this
    // unprivileged data-plane component. Ring publication remains separately
    // authorized by the owner and is not part of the pump.
    fn pump_admitted(
        &mut self,
        stack: &mut FlowStack,
        id: FlowId,
        path: &mut PathEvidence,
    ) -> Result<(), ClientError> {
        self.pump
            .step(
                stack,
                id,
                &mut path.tcp_upload_bytes,
                &mut path.tcp_download_bytes,
                &mut path.tcp_staged_bytes,
            )
            .map_err(|error| match error {
                PumpError::Stack(error) => stack_error(error),
                PumpError::Io => ClientError::Io,
            })
    }
}

struct UdpJob {
    task: Option<Worker<()>>,
    upload: mpsc::Sender<Vec<u8>>,
    download: mpsc::Receiver<NativeDatagram>,
    pending: Option<NativeDatagram>,
    staged: bool,
    created_at: Instant,
    first_reply_observed: bool,
}
impl Drop for UdpJob {
    fn drop(&mut self) {
        self.revoke_receipt();
        abort(&self.task);
    }
}
impl UdpJob {
    fn revoke_receipt(&self) {
        if let Some(reply) = &self.pending {
            reply.flow.retire();
        }
    }

    fn step(
        &mut self,
        stack: &mut FlowStack,
        id: FlowId,
        key: FlowKey,
        path: &mut PathEvidence,
    ) -> Result<(), ClientError> {
        // The relay needs the first datagram for classification; no output
        // is admitted until it has an actual committed flow receipt.
        match self.upload.try_reserve() {
            Ok(slot) => {
                let mut buf = [0; MTU];
                match stack.read(id, &mut buf) {
                    Ok(Read::Data(n)) => {
                        slot.send(buf[..n].to_vec());
                        path.udp_upload_queued = path.udp_upload_queued.saturating_add(1);
                    }
                    Ok(Read::Pending) | Err(StackError::Backpressure) => {}
                    Ok(Read::Eof) => return Err(denied()),
                    Err(error) => return Err(stack_error(error)),
                }
            }
            Err(mpsc::error::TrySendError::Full(_)) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => return Err(denied()),
        }
        if self.pending.is_none() {
            match self.download.try_recv() {
                Ok(reply) => {
                    self.pending = Some(reply);
                    self.staged = false;
                    path.udp_reply_dequeued = path.udp_reply_dequeued.saturating_add(1);
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => return Err(denied()),
            }
        }
        if let Some(reply) = &self.pending {
            carrier_socket::with_captured_registrar(&reply.registrar, || {
                reply.check(key, id.incarnation())
            })
            .map_err(|_| denied())??;
            if !self.staged && stack.write_capacity(id).map_err(stack_error)? >= MTU {
                reply.stage(key, id.incarnation(), |bytes| {
                    if stack.write(id, bytes).map_err(stack_error)? != bytes.len() {
                        return Err(denied());
                    }
                    Ok(())
                })?;
                self.staged = true;
                path.udp_reply_staged = path.udp_reply_staged.saturating_add(1);
            }
        }
        Ok(())
    }
}

// Separate worker execution from enqueue/observation delay without changing
// DNS authorization, scheduling, deadlines or the published response.
async fn timed_dns_prepare<T>(
    operation: impl std::future::Future<Output = Result<T, ClientError>>,
) -> Result<(T, Instant, Instant), ClientError> {
    let started = Instant::now();
    let prepared = operation.await?;
    Ok((prepared, started, Instant::now()))
}

struct DnsJob {
    resolver: IpAddr,
    framer: TcpFramer,
    task: Option<Worker<(PreparedVirtualDns, Instant, Instant)>>,
    query_started: Option<Instant>,
    reply: Option<NativeDnsReply>,
    written: usize,
    finished: bool,
    diagnostic: Option<Arc<tun_diagnostic::Reservation>>,
}
impl Drop for DnsJob {
    fn drop(&mut self) {
        abort(&self.task);
    }
}
impl DnsJob {
    #[allow(clippy::too_many_arguments)]
    async fn step(
        &mut self,
        runtime: &Arc<Runtime>,
        registrar: &Arc<dyn carrier_socket::Registrar>,
        stack: &mut FlowStack,
        store: &mut Store,
        id: FlowId,
        key: FlowKey,
        cancellation: &FlowCancellation,
        path: &mut PathEvidence,
    ) -> Result<(), ClientError> {
        if let Some((prepared, worker_started, worker_finished)) = completed(&mut self.task).await?
        {
            path.dns_prepared = path.dns_prepared.saturating_add(1);
            if let Some(started) = self.query_started.take() {
                path.record_dns_prepare(started, worker_started, worker_finished, Instant::now());
            }
            let started = Instant::now();
            self.reply = Some(prepared.publish(store).ok_or_else(denied)?);
            path.dns_published = path.dns_published.saturating_add(1);
            path.dns_max_publish_ms = path
                .dns_max_publish_ms
                .max(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
            self.written = 0;
        }
        if let Some(reply) = &self.reply {
            carrier_socket::with_captured_registrar(&reply.prepared.registrar, || {
                reply.check(key, id.incarnation())
            })
            .map_err(|_| denied())??;
            if self.written < reply.answer.len() {
                let capacity = stack.write_capacity(id).map_err(stack_error)?;
                if capacity != 0 && (key.transport == Transport::Tcp || capacity >= MTU) {
                    let mut count = 0;
                    reply.stage(key, id.incarnation(), |bytes| {
                        let bytes = &bytes[self.written..];
                        count = stack.write(id, bytes).map_err(stack_error)?;
                        if count > bytes.len()
                            || (key.transport == Transport::Udp && count != bytes.len())
                        {
                            return Err(denied());
                        }
                        Ok(())
                    })?;
                    self.written += count;
                }
            }
            if key.transport == Transport::Tcp
                && self.written == reply.answer.len()
                && !self.finished
            {
                // One DNS query per TCP connection. Close the local half
                // only after the entire authenticated response is staged;
                // retain the exact reply for ACK/retransmission until reap.
                stack.finish_tx(id).map_err(stack_error)?;
                self.finished = true;
            }
            return Ok(());
        }
        if self.task.is_some() || self.finished {
            return Ok(());
        }
        let mut buf = [0; MTU];
        let query = match stack.read(id, &mut buf) {
            Ok(Read::Data(n)) if key.transport == Transport::Udp => Some(buf[..n].to_vec()),
            Ok(Read::Data(n)) => self.framer.push(&buf[..n]).map_err(|_| denied())?,
            Ok(Read::Pending) | Err(StackError::Backpressure) => None,
            Ok(Read::Eof) => return Err(denied()),
            Err(error) => return Err(stack_error(error)),
        };
        if let Some(query) = query {
            self.query_started = Some(Instant::now());
            path.dns_queries = path.dns_queries.saturating_add(1);
            self.task = Some(spawn_scoped(
                registrar,
                cancellation,
                timed_dns_prepare(prepare_virtual_dns(
                    runtime.clone(),
                    key,
                    id.incarnation(),
                    self.resolver,
                    query,
                    cancellation.clone(),
                    self.diagnostic.clone(),
                )),
            ));
        }
        Ok(())
    }
}

enum Kind {
    Tcp(Box<TcpJob>),
    Udp(UdpJob),
    Dns(DnsJob),
}
struct Job {
    key: FlowKey,
    active: Arc<Active>,
    cancellation: FlowCancellation,
    last: Instant,
    last_served: Instant,
    kind: Kind,
    diagnostic: Option<Arc<tun_diagnostic::Reservation>>,
}
impl Drop for Job {
    fn drop(&mut self) {
        self.cancellation.retire();
    }
}

impl Job {
    fn expired(&self) -> bool {
        let limit = if matches!(&self.kind, Kind::Dns(_)) {
            DNS_IDLE
        } else {
            IDLE
        };
        self.last.elapsed() >= limit
    }

    fn live(&self, runtime: &Runtime) -> bool {
        self.cancellation.live()
            && runtime.live()
            && self.active.live()
            && self.diagnostic.as_ref().is_none_or(|lease| lease.live())
            && runtime
                .snapshot()
                .is_ok_and(|current| Arc::ptr_eq(&current, &self.active))
    }
    fn deliver(
        &self,
        id: FlowId,
        frame: &[u8],
        inject: impl FnOnce(&[u8]) -> Result<(), ClientError>,
    ) -> Result<(), ClientError> {
        match &self.kind {
            Kind::Tcp(job) => job.permit.as_ref().ok_or_else(denied)?.deliver(
                self.key,
                id.incarnation(),
                frame,
                inject,
            ),
            Kind::Udp(job) => job
                .pending
                .as_ref()
                .filter(|_| job.staged)
                .ok_or_else(denied)?
                .deliver(self.key, id.incarnation(), frame, inject),
            Kind::Dns(job) => {
                if let Some(reply) = &job.reply {
                    reply.deliver(self.key, id.incarnation(), frame, inject)
                } else {
                    // Local DNS TCP handshake/ACK only. No physical send
                    // and no app payload before protected resolution.
                    let meta = native_reply_meta(self.key, frame)?;
                    if self.key.transport != Transport::Tcp || meta.payload_len != 0 {
                        return Err(denied());
                    }
                    inject(frame)
                }
            }
        }
    }
    fn sent(&mut self) {
        self.last = Instant::now();
        match &mut self.kind {
            Kind::Udp(job) => {
                if let Some(reply) = job.pending.take() {
                    reply.complete();
                }
                job.staged = false;
            }
            Kind::Dns(job) if self.key.transport == Transport::Udp => {
                job.reply = None;
                job.written = 0;
            }
            _ => {}
        }
    }
    async fn stop(&mut self) -> Result<(), ClientError> {
        self.cancellation.retire();
        match &mut self.kind {
            Kind::Tcp(job) => {
                if let Some(permit) = &job.permit {
                    permit.retire();
                }
                cancel(&mut job.task).await
            }
            Kind::Udp(job) => {
                job.revoke_receipt();
                cancel(&mut job.task).await
            }
            Kind::Dns(job) => cancel(&mut job.task).await,
        }
    }
}

// The legacy worker_failed total also includes lifecycle-driven retirement.
// Classify its causes without changing which jobs are retired.
#[derive(Clone, Copy)]
enum JobFailure {
    NotLive,
    Expired,
    TcpStep,
    UdpStep,
    DnsStep,
}

// Bounded aggregate evidence, separate from application delivery counters.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct PathEvidence {
    invalid: u64,
    unsupported: u64,
    pressure: u64,
    closed: u64,
    worker_failed: u64,
    job_not_live: u64,
    job_expired: u64,
    tcp_step_failed: u64,
    udp_step_failed: u64,
    dns_step_failed: u64,
    output_denied: u64,
    ring_full: u64,
    udp_upload_queued: u64,
    udp_pass_carrier_rx: u64,
    udp_reply_dequeued: u64,
    udp_reply_staged: u64,
    udp_reply_injected: u64,
    dns_queries: u64,
    dns_prepared: u64,
    dns_published: u64,
    dns_max_prepare_ms: u64,
    dns_max_queue_ms: u64,
    dns_max_worker_ms: u64,
    dns_max_observe_ms: u64,
    dns_max_publish_ms: u64,
    max_ingress_ms: u64,
    max_capture_check_ms: u64,
    max_ready_selection_ms: u64,
    max_jobs_ms: u64,
    max_output_ms: u64,
    tcp_admitted: u64,
    tcp_max_admit_ms: u64,
    tcp_upload_bytes: u64,
    tcp_download_bytes: u64,
    tcp_staged_bytes: u64,
    tcp_injected_bytes: u64,
    max_tick_ms: u64,
    slow_ticks: u64,
}

impl PathEvidence {
    fn record_job_failure(&mut self, reason: JobFailure) {
        self.worker_failed = self.worker_failed.saturating_add(1);
        let count = match reason {
            JobFailure::NotLive => &mut self.job_not_live,
            JobFailure::Expired => &mut self.job_expired,
            JobFailure::TcpStep => &mut self.tcp_step_failed,
            JobFailure::UdpStep => &mut self.udp_step_failed,
            JobFailure::DnsStep => &mut self.dns_step_failed,
        };
        *count = count.saturating_add(1);
    }

    fn record_dns_prepare(
        &mut self,
        queued: Instant,
        worker_started: Instant,
        worker_finished: Instant,
        observed: Instant,
    ) {
        self.dns_max_prepare_ms = self
            .dns_max_prepare_ms
            .max(elapsed_millis(observed.saturating_duration_since(queued)));
        self.dns_max_queue_ms = self.dns_max_queue_ms.max(elapsed_millis(
            worker_started.saturating_duration_since(queued),
        ));
        self.dns_max_worker_ms = self.dns_max_worker_ms.max(elapsed_millis(
            worker_finished.saturating_duration_since(worker_started),
        ));
        self.dns_max_observe_ms = self.dns_max_observe_ms.max(elapsed_millis(
            observed.saturating_duration_since(worker_finished),
        ));
    }

    fn record_tick(&mut self, elapsed: Duration) {
        let millis = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        self.max_tick_ms = self.max_tick_ms.max(millis);
        if elapsed >= Duration::from_millis(100) {
            self.slow_ticks = self.slow_ticks.saturating_add(1);
        }
    }

    fn ingest_rejected(&mut self, error: StackError) {
        let count = match error {
            StackError::Invalid => &mut self.invalid,
            StackError::Unsupported => &mut self.unsupported,
            StackError::Capacity | StackError::Backpressure => &mut self.pressure,
            StackError::Closed => &mut self.closed,
            StackError::Stack | StackError::Stale => return,
        };
        *count = count.saturating_add(1);
    }
}

struct Actor<'a, R> {
    runtime: Arc<Runtime>,
    registrar: Arc<dyn carrier_socket::Registrar>,
    capture: Capture,
    stack: FlowStack,
    ring: &'a mut R,
    store: &'a mut Store,
    capture_live: &'a dyn Fn() -> bool,
    capture_checked: Instant,
    jobs: HashMap<FlowId, Job>,
    flow_schedule: FlowSchedule,
    #[cfg(all(windows, target_arch = "x86_64"))]
    counters: crate::anti_dpi::session::TunCounters,
    path: PathEvidence,
    #[cfg(all(windows, target_arch = "x86_64"))]
    last_evidence: Option<(crate::anti_dpi::session::TunCounters, PathEvidence)>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    evidence_at: Instant,
    started: Instant,
    retired: bool,
    diagnostic_rx: mpsc::Receiver<crate::anti_dpi::session::Job>,
    diagnostic_worker: Option<JoinHandle<()>>,
    diagnostic_registry: Arc<tun_diagnostic::Registry>,
}
// Cancellation of the entire actor must revoke admission before its jobs
// are dropped. Persistent Guard ownership remains with the platform owner.
impl<R> Drop for Actor<'_, R> {
    fn drop(&mut self) {
        self.runtime.revoke();
        #[cfg(all(windows, target_arch = "x86_64"))]
        self.runtime.control.clear_tun_counters();
        self.diagnostic_registry.retire();
        if let Some(worker) = &self.diagnostic_worker {
            worker.abort();
        }
        if !self.retired {
            let _ = self.registrar.retire();
        }
    }
}
impl<R: PacketRing> Actor<'_, R> {
    fn new_job(&mut self, id: FlowId, tuple: Tuple) -> Result<(), ClientError> {
        if !self.runtime.live() {
            return Err(denied());
        }
        let key = self.capture.key(tuple);
        let active = self.runtime.snapshot()?;
        if !active.live() || !active.document().anti_dpi.consent.direct_egress {
            return Err(denied());
        }
        let cancellation = FlowCancellation::default();
        let diagnostic;
        let kind = if key.destination.port() == 53 {
            diagnostic = self
                .diagnostic_registry
                .claim(key, id.incarnation(), None)?;
            let resolver = self.capture.resolver(key).ok_or_else(denied)?;
            self.stack.admit(id).map_err(stack_error)?;
            Kind::Dns(DnsJob {
                resolver,
                framer: TcpFramer::default(),
                task: None,
                query_started: None,
                reply: None,
                written: 0,
                finished: false,
                diagnostic: diagnostic.clone(),
            })
        } else {
            // No DNS address may be resolved/dialed as an ordinary literal.
            if [self.capture.dns4, self.capture.dns6].contains(&key.destination.ip()) {
                return Err(denied());
            }
            let mut target =
                NativeTarget::resolve(self.store, key, id.incarnation(), cancellation.clone())?;
            let name = match &target.address {
                Address::Dns(name) => Some(name.as_str()),
                _ => None,
            };
            diagnostic = self
                .diagnostic_registry
                .claim(key, id.incarnation(), name)?;
            target.diagnostic = diagnostic.clone();
            match key.transport {
                Transport::Tcp => {
                    let (pipe, relay) = tokio::io::duplex(PIPE);
                    let (ready_tx, ready) = oneshot::channel();
                    let task = spawn_scoped(
                        &self.registrar,
                        &cancellation,
                        relay_tun_tcp(self.runtime.clone(), target, relay, ready_tx),
                    );
                    Kind::Tcp(Box::new(TcpJob {
                        task: Some(task),
                        ready,
                        permit: None,
                        pump: TcpPump::new(pipe),
                        created_at: Instant::now(),
                        finished: None,
                    }))
                }
                Transport::Udp => {
                    let (upload, queued) = mpsc::channel(8);
                    let (output, download) = mpsc::channel(1);
                    self.stack.admit(id).map_err(stack_error)?;
                    let task = spawn_scoped(
                        &self.registrar,
                        &cancellation,
                        relay_tun_udp(self.runtime.clone(), target, queued, output),
                    );
                    Kind::Udp(UdpJob {
                        task: Some(task),
                        upload,
                        download,
                        pending: None,
                        staged: false,
                        created_at: Instant::now(),
                        first_reply_observed: false,
                    })
                }
            }
        };
        self.jobs.insert(
            id,
            Job {
                key,
                active,
                cancellation,
                last: Instant::now(),
                last_served: Instant::now(),
                kind,
                diagnostic,
            },
        );
        Ok(())
    }

    async fn retire(&mut self, id: FlowId) -> Result<(), ClientError> {
        // Close per-incarnation authority even before a receipt exists,
        // then revoke queued ring tickets before joining or tuple reuse.
        if let Some(job) = self.jobs.get(&id) {
            job.cancellation.retire();
        }
        self.stack.revoke(id).map_err(stack_error)?;
        if let Some(job) = self.jobs.get_mut(&id) {
            job.stop().await?;
        }
        // Keep the job and its tuple reserved on a timed-out/cancelled
        // join. Actor shutdown can retry cleanup, not reuse the tuple.
        self.stack.reap(id).map_err(stack_error)?;
        self.jobs.remove(&id);
        Ok(())
    }

    fn diagnostics(&mut self) {
        if self
            .diagnostic_worker
            .as_ref()
            .is_some_and(JoinHandle::is_finished)
        {
            // A finished task has already dropped its application sockets.
            let _ = self.diagnostic_worker.take();
        }
        if let Ok(job) = self.diagnostic_rx.try_recv() {
            if self.diagnostic_worker.is_some() {
                let _ = job.updates.send(DiagnosticUpdate::Done(Err(
                    "A TUN diagnostic job is already running".into(),
                )));
            } else {
                self.diagnostic_worker = Some(tokio::spawn(tun_diagnostic::run_job(
                    self.runtime.clone(),
                    self.diagnostic_registry.clone(),
                    job,
                )));
            }
        }
    }

    async fn flush_output(&mut self, budget: &mut usize) -> Result<(), ClientError> {
        if self.runtime.control.stop.load(Ordering::Acquire) {
            return Ok(());
        }
        // Refresh time after each worker batch. All output still uses
        // the original per-frame authorization and exact ticket commit.
        let ms = i64::try_from(self.started.elapsed().as_millis()).map_err(|_| denied())?;
        let slice_started = Instant::now();
        self.stack.poll(ms).map_err(stack_error)?;
        let mut attempts = 0;
        let mut packet_buffer = [0; MTU];
        while *budget != 0 {
            if !cooperate(WORK - *budget, &self.runtime.control).await {
                return Ok(());
            }
            if ring_quantum_exhausted(attempts, slice_started.elapsed()) {
                break;
            }
            let Some((meta, packet)) = self.stack.peek_output().map_err(stack_error)? else {
                break;
            };
            // One shared attempt budget for the entire actor tick.
            *budget -= 1;
            attempts += 1;
            // Copy at most one MTU so the actor can safely revoke/commit
            // the stack ticket after consulting the worker and native ring.
            let packet_buffer = packet_buffer.get_mut(..packet.len()).ok_or_else(denied)?;
            packet_buffer.copy_from_slice(packet);
            let packet: &[u8] = packet_buffer;
            if !self.runtime.live() {
                return Err(denied());
            }
            let OutputMeta { flow, ticket, .. } = meta;
            let Some(job) = self.jobs.get(&flow) else {
                return Err(denied());
            };
            if !job.live(&self.runtime) || job.expired() {
                self.retire(flow).await?;
                continue;
            }
            let mut sent = false;
            let mut ring_failed = false;
            let result = job.deliver(flow, packet, |bytes| match self.ring.try_send(bytes) {
                Ok(value) => {
                    sent = value;
                    Ok(())
                }
                Err(error) => {
                    crate::diag!(
                        Error,
                        "tun_runtime",
                        "stage_failed",
                        "stage" = crate::diagnostics::Value::Label("ring_send"),
                        "os_code" = crate::diagnostics::Value::Count(u64::from(
                            error.raw_os_error().unwrap_or(0) as u32
                        ))
                    );
                    ring_failed = true;
                    Err(ClientError::Io)
                }
            });
            if ring_failed {
                return Err(ClientError::Io);
            }
            if result.is_err() {
                self.path.output_denied = self.path.output_denied.saturating_add(1);
                self.retire(flow).await?;
                continue;
            }
            if !sent {
                self.path.ring_full = self.path.ring_full.saturating_add(1);
                *budget = 0;
                break;
            } // exact ticket and UDP receipt retained; retry next tick
            #[cfg(all(windows, target_arch = "x86_64"))]
            self.counters.inject_packet(packet.len());
            self.stack.commit_output(ticket).map_err(stack_error)?;
            let job = self.jobs.get_mut(&flow).ok_or_else(denied)?;
            if let Some(lease) = &job.diagnostic {
                let actual = native_reply_meta(job.key, packet)?;
                if actual.payload_len != 0 && lease.delivered(job.key, flow.incarnation()).is_err()
                {
                    self.retire(flow).await?;
                    continue;
                }
            }
            if matches!(&job.kind, Kind::Tcp(_)) {
                let actual = native_reply_meta(job.key, packet)?;
                self.path.tcp_injected_bytes = self
                    .path
                    .tcp_injected_bytes
                    .saturating_add(actual.payload_len as u64);
            }
            if let Kind::Udp(udp) = &mut job.kind {
                self.path.udp_reply_injected = self.path.udp_reply_injected.saturating_add(1);
                if !udp.first_reply_observed {
                    udp.first_reply_observed = true;
                    // A fixed small number of first-reply observations,
                    // with no endpoint, flow identifier or payload data.
                    if self.path.udp_reply_injected <= 16 {
                        crate::diag!(
                            Info,
                            "tun_runtime",
                            "udp_first_reply_injected",
                            "address_family" =
                                crate::diagnostics::Value::Count(if job.key.source.is_ipv4() {
                                    4
                                } else {
                                    6
                                }),
                            "duration_ms" = crate::diagnostics::Value::Count(
                                u64::try_from(udp.created_at.elapsed().as_millis())
                                    .unwrap_or(u64::MAX)
                            )
                        );
                    }
                }
            }
            job.sent();
        }
        self.path.max_output_ms = self
            .path
            .max_output_ms
            .max(elapsed_millis(slice_started.elapsed()));
        Ok(())
    }

    async fn tick(&mut self) -> Result<(), ClientError> {
        if self.runtime.control.stop.load(Ordering::Acquire) {
            return Ok(());
        }
        let tick_started = Instant::now();
        // A silent/idle ring must not mask policy loss or a DNS/route
        // change. WFP is checked separately by Runtime before egress.
        if !self.runtime.live() {
            crate::diag!(
                Error,
                "tun_runtime",
                "stage_failed",
                "stage" = crate::diagnostics::Value::Label("runtime_live")
            );
            return Err(denied());
        }
        if !self.runtime.snapshot()?.live() {
            crate::diag!(
                Error,
                "tun_runtime",
                "stage_failed",
                "stage" = crate::diagnostics::Value::Label("active_policy_live")
            );
            return Err(denied());
        }
        if self.capture_checked.elapsed() >= Duration::from_millis(250) {
            let check_started = Instant::now();
            let live = (self.capture_live)();
            self.path.max_capture_check_ms = self
                .path
                .max_capture_check_ms
                .max(elapsed_millis(check_started.elapsed()));
            if !live {
                crate::diag!(
                    Error,
                    "tun_runtime",
                    "stage_failed",
                    "stage" = crate::diagnostics::Value::Label("capture_inventory")
                );
                return Err(denied());
            }
            self.capture_checked = Instant::now();
        }
        self.diagnostics();
        let ingress_started = Instant::now();
        let mut frame = [0; MTU];
        for index in 0..WORK {
            if !cooperate(index, &self.runtime.control).await {
                return Ok(());
            }
            if ring_quantum_exhausted(index, ingress_started.elapsed()) {
                break;
            }
            if !self.runtime.live() {
                return Err(denied());
            }
            let Some(n) = self.ring.receive(&mut frame).map_err(|error| {
                crate::diag!(
                    Error,
                    "tun_runtime",
                    "stage_failed",
                    "stage" = crate::diagnostics::Value::Label("ring_receive"),
                    "os_code" = crate::diagnostics::Value::Count(u64::from(
                        error.raw_os_error().unwrap_or(0) as u32
                    ))
                );
                ClientError::Io
            })?
            else {
                break;
            };
            if n == 0 || n > MTU {
                continue;
            }
            #[cfg(all(windows, target_arch = "x86_64"))]
            self.counters.receive_packet(n);
            match self.stack.ingest(&frame[..n], true) {
                Ok(Ingress::New(id, tuple)) => {
                    let result = self.new_job(id, tuple);
                    #[cfg(all(windows, target_arch = "x86_64"))]
                    if result.is_ok() {
                        self.counters.created = self.counters.created.saturating_add(1);
                    } else {
                        self.counters.rejected = self.counters.rejected.saturating_add(1);
                    }
                    if result.is_err() {
                        self.retire(id).await?;
                    }
                }
                Ok(Ingress::Existing(id)) => {
                    if let Some(job) = self.jobs.get_mut(&id) {
                        job.last = Instant::now();
                    }
                }
                Err(StackError::Stack | StackError::Stale) => {
                    crate::diag!(
                        Error,
                        "tun_runtime",
                        "stage_failed",
                        "stage" = crate::diagnostics::Value::Label("stack_ingest")
                    );
                    return Err(ClientError::Protocol);
                }
                Err(error) => self.path.ingest_rejected(error),
            }
        }
        self.path.max_ingress_ms = self
            .path
            .max_ingress_ms
            .max(elapsed_millis(ingress_started.elapsed()));
        // Newly spawned carrier workers must get a turn before readiness
        // is sampled, including when a short ingress drain never yielded.
        tokio::task::yield_now().await;
        if self.runtime.control.stop.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut output_budget = WORK;
        // Already-authorized output and ACKs need not wait for a flow
        // sweep. Both drains share the existing exact attempt budget.
        // Sample worker readiness after this drain, not before a possible
        // cooperative yield or synchronous native check.
        self.flush_output(&mut output_budget).await?;
        if self.runtime.control.stop.load(Ordering::Acquire) {
            return Ok(());
        }
        let selection_started = Instant::now();
        let ids = self.stack.ids();
        // An entire sweep over idle jobs can monopolize the service
        // owner under expensive native readback. Interleave ring ingress
        // and egress with bounded flow batches. Every actual operation still
        // runs its original liveness and per-incarnation authorization.
        let ready = ids.iter().copied().filter_map(|id| {
            let job = self.jobs.get(&id)?;
            let pending = self.stack.has_pending_input(id);
            // Admission completion is actionable even when no data
            // has been staged yet. A running relay is not a finished task.
            let priority = match &job.kind {
                Kind::Tcp(tcp)
                    if tcp_permit_ready(&tcp.ready, tcp.permit.is_some())
                        || tcp_reply_ready(
                            tcp.pump.pipe_read_ready.pending(),
                            tcp.pump.down.is_empty(),
                            tcp.pump.download_eof,
                            self.stack.has_pending_output_capacity(id),
                        ) =>
                {
                    2
                }
                Kind::Tcp(tcp)
                    if (pending && tcp.pump.up.is_empty())
                        || (!tcp.pump.up.is_empty() && tcp.pump.pipe_write_ready.pending())
                        || tcp.task.as_ref().is_some_and(JoinHandle::is_finished) =>
                {
                    1
                }
                Kind::Udp(udp)
                    if (udp.pending.is_none() && !udp.download.is_empty())
                        || (udp.pending.is_some() && !udp.staged) =>
                {
                    2
                }
                Kind::Dns(dns)
                    if dns.task.as_ref().is_some_and(JoinHandle::is_finished)
                        || dns
                            .reply
                            .as_ref()
                            .is_some_and(|reply| dns.written < reply.answer.len()) =>
                {
                    3
                }
                Kind::Udp(udp) if pending && udp.upload.capacity() != 0 => 1,
                Kind::Dns(dns)
                    if pending && dns.task.is_none() && dns.reply.is_none() && !dns.finished =>
                {
                    1
                }
                _ => 0,
            };
            (priority != 0).then_some((id, priority, job.last_served))
        });
        // Keep one slot for fresh input even under a continuous stream of
        // completed DNS or carrier replies. Unused slots fall back to the
        // same bounded fair sweep. Select both in one scan without allocating
        // an intermediate ready vector or changing authorization.
        let preferred = preferred_ready(ready, &mut self.flow_schedule.dns_reply_turn);
        let batch =
            self.flow_schedule
                .batch(&ids, preferred.into_iter().flatten(), FlowId::incarnation);
        self.path.max_ready_selection_ms = self
            .path
            .max_ready_selection_ms
            .max(elapsed_millis(selection_started.elapsed()));
        let jobs_started = Instant::now();
        for (index, id) in batch.into_iter().enumerate() {
            // A single flow may perform several synchronous checks.
            // Yield between jobs, never inside an authorization/syscall.
            if index != 0 {
                tokio::task::yield_now().await;
            }
            if self.runtime.control.stop.load(Ordering::Acquire) {
                return Ok(());
            }
            let Some(job) = self.jobs.get_mut(&id) else {
                // A preceding output batch may have revoked and joined
                // this flow. Retire only if its stack slot still exists.
                if self.stack.tuple(id).is_some() {
                    self.retire(id).await?;
                }
                continue;
            };
            job.last_served = Instant::now();
            let mut newly_admitted = false;
            let lifecycle_failure = if !job.live(&self.runtime) {
                Some(JobFailure::NotLive)
            } else if job.expired() {
                Some(JobFailure::Expired)
            } else {
                None
            };
            let result = if lifecycle_failure.is_some() {
                Err(denied())
            } else {
                match &mut job.kind {
                    Kind::Tcp(tcp) => {
                        let was_admitted = tcp.permit.is_some();
                        let result = completed(&mut tcp.task).await;
                        let result = match result {
                            Ok(Some(())) => {
                                tcp.finished = Some(Instant::now());
                                tcp.step(&mut self.stack, id, job.key, &mut self.path)
                            }
                            Ok(None)
                                if tcp
                                    .finished
                                    .is_some_and(|t| t.elapsed() >= Duration::from_secs(5)) =>
                            {
                                Err(denied())
                            }
                            Ok(None) => tcp.step(&mut self.stack, id, job.key, &mut self.path),
                            Err(error) => Err(error),
                        };
                        if !was_admitted && tcp.permit.is_some() && result.is_ok() {
                            newly_admitted = true;
                            self.path.tcp_admitted = self.path.tcp_admitted.saturating_add(1);
                            self.path.tcp_max_admit_ms = self
                                .path
                                .tcp_max_admit_ms
                                .max(elapsed_millis(tcp.created_at.elapsed()));
                        }
                        result
                    }
                    Kind::Udp(udp) => match completed(&mut udp.task).await {
                        Ok(None) => udp.step(&mut self.stack, id, job.key, &mut self.path),
                        _ => Err(denied()),
                    },
                    Kind::Dns(dns) => {
                        dns.step(
                            &self.runtime,
                            &self.registrar,
                            &mut self.stack,
                            self.store,
                            id,
                            job.key,
                            &job.cancellation,
                            &mut self.path,
                        )
                        .await
                    }
                }
            };
            // A worker future may have yielded while the authenticated
            // Disconnect was accepted. Global cleanup owns all remaining
            // slots in that case, rather than treating stop as flow failure.
            if self.runtime.control.stop.load(Ordering::Acquire) {
                return Ok(());
            }
            if result.is_err() {
                let reason = lifecycle_failure.unwrap_or(match &job.kind {
                    Kind::Tcp(_) => JobFailure::TcpStep,
                    Kind::Udp(_) => JobFailure::UdpStep,
                    Kind::Dns(_) => JobFailure::DnsStep,
                });
                self.path.record_job_failure(reason);
                self.retire(id).await?;
            } else if newly_admitted && output_budget != 0 {
                // A TCP SYN/ACK must not wait behind unrelated DNS work
                // after the exact carrier permit has already been accepted.
                // This uses the same authorization, ticket and shared
                // attempt budget as the two ordinary drains; a full ring
                // still ends output attempts for this tick.
                self.flush_output(&mut output_budget).await?;
            }
        }
        self.path.max_jobs_ms = self
            .path
            .max_jobs_ms
            .max(elapsed_millis(jobs_started.elapsed()));
        // Give relay workers an opportunity to progress after the batch,
        // before polling the stack and injecting the newly staged output.
        tokio::task::yield_now().await;
        self.flush_output(&mut output_budget).await?;
        if self.runtime.control.stop.load(Ordering::Acquire) {
            return Ok(());
        }
        // Normal TCP completion: only free after all stack output/ACKs
        // have drained. Revocation paths explicitly clear pending output.
        for id in self.stack.ids() {
            let done = self.jobs.get(&id).is_some_and(|job| match &job.kind {
                Kind::Tcp(tcp) => {
                    tcp.finished.is_some() && tcp.pump.download_eof && tcp.pump.down.is_empty()
                }
                Kind::Dns(dns) => dns.finished,
                _ => false,
            });
            if done && self.stack.reap(id).is_ok() {
                self.jobs.remove(&id);
            }
        }
        self.path.record_tick(tick_started.elapsed());
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            self.path.udp_pass_carrier_rx = self.runtime.native_udp_pass_rx.load(Ordering::Relaxed);
            self.counters.active = self.jobs.len() as u64;
            self.runtime.control.publish_tun_counters(self.counters);
            // At most one changed snapshot per second, never per packet.
            // No addresses, ports, identifiers or payload are recorded.
            let snapshot = (self.counters, self.path);
            if self.evidence_at.elapsed() >= Duration::from_secs(1)
                && self.last_evidence != Some(snapshot)
            {
                self.evidence_at = Instant::now();
                self.last_evidence = Some(snapshot);
                crate::diag!(
                    Info,
                    "tun_runtime",
                    "path_counters",
                    "received_packets" =
                        crate::diagnostics::Value::Count(self.counters.received_packets),
                    "injected_packets" =
                        crate::diagnostics::Value::Count(self.counters.injected_packets),
                    "created_flows" = crate::diagnostics::Value::Count(self.counters.created),
                    "rejected_flows" = crate::diagnostics::Value::Count(self.counters.rejected),
                    "invalid_frames" = crate::diagnostics::Value::Count(self.path.invalid),
                    "unsupported_frames" = crate::diagnostics::Value::Count(self.path.unsupported),
                    "pressure_frames" = crate::diagnostics::Value::Count(self.path.pressure),
                    "closed_frames" = crate::diagnostics::Value::Count(self.path.closed),
                    "worker_failed" = crate::diagnostics::Value::Count(self.path.worker_failed),
                    "job_not_live" = crate::diagnostics::Value::Count(self.path.job_not_live),
                    "job_expired" = crate::diagnostics::Value::Count(self.path.job_expired),
                    "tcp_step_failed" = crate::diagnostics::Value::Count(self.path.tcp_step_failed),
                    "udp_step_failed" = crate::diagnostics::Value::Count(self.path.udp_step_failed),
                    "dns_step_failed" = crate::diagnostics::Value::Count(self.path.dns_step_failed),
                    "output_denied" = crate::diagnostics::Value::Count(self.path.output_denied),
                    "ring_full" = crate::diagnostics::Value::Count(self.path.ring_full),
                    "udp_upload_queued" =
                        crate::diagnostics::Value::Count(self.path.udp_upload_queued),
                    "udp_pass_carrier_rx" =
                        crate::diagnostics::Value::Count(self.path.udp_pass_carrier_rx),
                    "udp_reply_dequeued" =
                        crate::diagnostics::Value::Count(self.path.udp_reply_dequeued),
                    "udp_reply_staged" =
                        crate::diagnostics::Value::Count(self.path.udp_reply_staged),
                    "udp_reply_injected" =
                        crate::diagnostics::Value::Count(self.path.udp_reply_injected),
                    "dns_queries" = crate::diagnostics::Value::Count(self.path.dns_queries),
                    "dns_prepared" = crate::diagnostics::Value::Count(self.path.dns_prepared),
                    "dns_published" = crate::diagnostics::Value::Count(self.path.dns_published),
                    "dns_max_prepare_ms" =
                        crate::diagnostics::Value::Count(self.path.dns_max_prepare_ms),
                    "dns_max_publish_ms" =
                        crate::diagnostics::Value::Count(self.path.dns_max_publish_ms),
                    "dns_max_queue_ms" =
                        crate::diagnostics::Value::Count(self.path.dns_max_queue_ms),
                    "dns_max_worker_ms" =
                        crate::diagnostics::Value::Count(self.path.dns_max_worker_ms),
                    "dns_max_observe_ms" =
                        crate::diagnostics::Value::Count(self.path.dns_max_observe_ms),
                    "max_ingress_ms" = crate::diagnostics::Value::Count(self.path.max_ingress_ms),
                    "max_capture_check_ms" =
                        crate::diagnostics::Value::Count(self.path.max_capture_check_ms),
                    "max_ready_selection_ms" =
                        crate::diagnostics::Value::Count(self.path.max_ready_selection_ms),
                    "max_jobs_ms" = crate::diagnostics::Value::Count(self.path.max_jobs_ms),
                    "max_output_ms" = crate::diagnostics::Value::Count(self.path.max_output_ms),
                    "tcp_admitted" = crate::diagnostics::Value::Count(self.path.tcp_admitted),
                    "tcp_max_admit_ms" =
                        crate::diagnostics::Value::Count(self.path.tcp_max_admit_ms),
                    "tcp_upload_bytes" =
                        crate::diagnostics::Value::Count(self.path.tcp_upload_bytes),
                    "tcp_download_bytes" =
                        crate::diagnostics::Value::Count(self.path.tcp_download_bytes),
                    "tcp_staged_bytes" =
                        crate::diagnostics::Value::Count(self.path.tcp_staged_bytes),
                    "tcp_injected_bytes" =
                        crate::diagnostics::Value::Count(self.path.tcp_injected_bytes),
                    "max_tick_ms" = crate::diagnostics::Value::Count(self.path.max_tick_ms),
                    "slow_ticks" = crate::diagnostics::Value::Count(self.path.slow_ticks)
                );
            }
        }
        Ok(())
    }

    async fn run(mut self) -> Result<(), ClientError> {
        let mut clock = tokio::time::interval(TICK);
        clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let result = loop {
            clock.tick().await;
            if self.runtime.control.stop.load(Ordering::Acquire) {
                break Ok(());
            }
            if let Err(error) = self.tick().await {
                break Err(error);
            }
        };
        // Close all authority before the first cleanup await. A stalled
        // diagnostic must never keep production carrier permits alive.
        self.runtime.revoke();
        self.diagnostic_registry.retire();
        let revoked = self.registrar.retire().map_err(|_| denied());
        self.retired = revoked.is_ok();
        if let Some(worker) = &self.diagnostic_worker {
            worker.abort();
        }
        let mut cleanup = Ok(());
        // Stop every worker first, then join; a single unresponsive
        // worker must not leave the others sending on an old scope.
        for job in self.jobs.values() {
            job.cancellation.retire();
            match &job.kind {
                Kind::Tcp(tcp) => {
                    if let Some(permit) = &tcp.permit {
                        permit.retire();
                    }
                    abort(&tcp.task);
                }
                Kind::Udp(udp) => {
                    udp.revoke_receipt();
                    abort(&udp.task);
                }
                Kind::Dns(dns) => abort(&dns.task),
            }
        }
        let diagnostic_cleanup = cancel(&mut self.diagnostic_worker).await;
        let deadline = Instant::now() + Duration::from_secs(2);
        for id in self.stack.ids() {
            match tokio::time::timeout_at(deadline, self.retire(id)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => cleanup = Err(error),
                Err(_) => {
                    cleanup = Err(ClientError::Timeout);
                    break;
                }
            }
        }
        for (stage, failed) in [
            ("actor_tick", result.is_err()),
            ("diagnostic_cleanup", diagnostic_cleanup.is_err()),
            ("registrar_retire", revoked.is_err()),
            ("flow_cleanup", cleanup.is_err()),
        ] {
            if failed {
                crate::diag!(
                    Error,
                    "tun_runtime",
                    "stage_failed",
                    "stage" = crate::diagnostics::Value::Label(stage)
                );
            }
        }
        result.and(diagnostic_cleanup).and(revoked).and(cleanup)
    }
}

/// Concrete Wintun entry point: derive source addresses and interface from
/// the same verified capture plan, never from an IPC-supplied tuple.
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_wintun(
    active: Arc<Active>,
    expected: [u8; 32],
    control: Arc<Control>,
    ring: &mut crate::routing::wintun::Ring,
    owned_capture: &crate::routing::wintun::capture::OwnedCapture,
    store: &mut Store,
    registrar: Arc<dyn carrier_socket::Registrar>,
    guard: Arc<dyn Fn() -> bool + Send + Sync>,
    diagnostic_rx: mpsc::Receiver<crate::anti_dpi::session::Job>,
) -> Result<(), ClientError> {
    use crate::routing::wintun::capture::{DNS4, DNS6, SOURCE4, SOURCE6};
    if !guard() {
        return Err(denied());
    }
    owned_capture.verify_ring(ring).map_err(|_| denied())?;
    let capture = Capture {
        interface: ring.interface_index().map_err(|_| denied())?,
        source4: SOURCE4.into(),
        source6: SOURCE6.into(),
        dns4: DNS4.into(),
        dns6: DNS6.into(),
    };
    let capture_live = || owned_capture.verify().is_ok();
    serve_owned(
        active,
        expected,
        control,
        ring,
        store,
        capture,
        registrar,
        guard,
        &capture_live,
        diagnostic_rx,
    )
    .await
}

/// Called by the protected machine owner only after installing and reading
/// back the actual Guard/capture and creating the exact Wintun session.
/// Returning never removes routes or Guard: recovery/explicit scope release
/// belong to PlatformOwner, including after a task error or cancellation.
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_owned<R: PacketRing>(
    active: Arc<Active>,
    expected: [u8; 32],
    control: Arc<Control>,
    ring: &mut R,
    store: &mut Store,
    capture: Capture,
    registrar: Arc<dyn carrier_socket::Registrar>,
    guard: Arc<dyn Fn() -> bool + Send + Sync>,
    capture_live: &dyn Fn() -> bool,
    diagnostic_rx: mpsc::Receiver<crate::anti_dpi::session::Job>,
) -> Result<(), ClientError> {
    if !capture_live()
        || active.policy().digest() != expected
        || !active.live()
        || !capture.valid()
        || !guard()
        || control.stop.load(Ordering::Acquire)
    {
        return Err(denied());
    }
    if !active.document().anti_dpi.consent.direct_egress
        || active.document().anti_dpi.resolver.is_none()
    {
        return Err(ClientError::Configuration);
    }
    let roots = crate::net::tls::native_roots();
    if roots.is_empty() {
        return Err(ClientError::Tls);
    }
    let epoch = network_scope::generation().ok_or_else(denied)?;
    use ring::rand::SecureRandom as _;
    let mut random = [0; 8];
    ring::rand::SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| denied())?;
    let stack = FlowStack::new(
        Some(capture.source4),
        Some(capture.source6),
        u64::from_ne_bytes(random),
    )
    .map_err(stack_error)?;
    let runtime = Arc::new(Runtime {
        active: RwLock::new(active),
        epoch,
        roots,
        resolver_slots: crate::net::probe::PriorityBudget::new(),
        flows: FlowTable::standalone(),
        tun_evidence: dpi::StandaloneEvidence::new(),
        native_tun: true,
        native_guard: Some(guard.clone()),
        native_udp_pass_rx: Default::default(),
        control: control.clone(),
    });
    if !guard()
        || !capture_live()
        || network_scope::generation() != Some(epoch)
        || !runtime.snapshot()?.live()
    {
        return Err(denied());
    }
    control.set_phase(Phase::Connected);
    runtime.publication_status();
    let result = Actor {
        runtime: runtime.clone(),
        registrar,
        capture,
        stack,
        ring,
        store,
        capture_live,
        capture_checked: Instant::now(),
        jobs: HashMap::new(),
        flow_schedule: FlowSchedule::default(),
        #[cfg(all(windows, target_arch = "x86_64"))]
        counters: Default::default(),
        path: Default::default(),
        #[cfg(all(windows, target_arch = "x86_64"))]
        last_evidence: None,
        #[cfg(all(windows, target_arch = "x86_64"))]
        evidence_at: Instant::now(),
        started: Instant::now(),
        retired: false,
        diagnostic_rx,
        diagnostic_worker: None,
        diagnostic_registry: Arc::new(tun_diagnostic::Registry::new(capture)),
    }
    .run()
    .await;
    control.set_phase(if result.is_ok() {
        Phase::Stopping
    } else {
        Phase::Failed
    });
    result
}

#[cfg(test)]
mod cleanup_tests {
    use super::*;
    use crate::routing::tcp_pump::PipeReady;
    use std::{
        pin::Pin,
        task::{Context, Poll, Waker},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    #[tokio::test]
    async fn cooperative_boundary_observes_disconnect_before_next_operation() {
        let (control, _commands) = Control::channel().unwrap();
        assert!(cooperate(0, &control).await);
        // join! first polls the real actor boundary to Pending, then the
        // competing control future sets STOP before that boundary resumes.
        let (may_continue, ()) = tokio::join!(cooperate(COOPERATIVE_BATCH, &control), async {
            control.disconnect()
        },);
        assert!(!may_continue);
        assert!(!cooperate(0, &control).await);
    }

    // Exercise the same Actor tick/flush/retirement sequence with either
    // a controlled refusal or an actually saturated native output ring.
    // Ingress remains synthetic and all physical carriers are refused;
    // neither fixture establishes machine-wide native enforcement.
    struct PressureRing<'a> {
        ingress: std::collections::VecDeque<Vec<u8>>,
        native: Option<&'a mut crate::routing::wintun::Ring>,
        blocked: bool,
        refused: Vec<Vec<u8>>,
        delivered: Vec<Vec<u8>>,
    }

    impl PacketRing for PressureRing<'_> {
        fn receive(&mut self, out: &mut [u8]) -> std::io::Result<Option<usize>> {
            let Some(frame) = self.ingress.pop_front() else {
                return Ok(None);
            };
            assert!(frame.len() <= out.len());
            out[..frame.len()].copy_from_slice(&frame);
            Ok(Some(frame.len()))
        }

        fn try_send(&mut self, frame: &[u8]) -> std::io::Result<bool> {
            let sent = match &mut self.native {
                Some(ring) => ring.try_send(frame)?,
                None => !self.blocked,
            };
            if sent {
                self.delivered.push(frame.to_vec());
            } else {
                self.refused.push(frame.to_vec());
            }
            Ok(sent)
        }
    }

    #[derive(Default)]
    struct RefuseCarriers {
        retired: std::sync::atomic::AtomicBool,
    }

    impl carrier_socket::Registrar for RefuseCarriers {
        fn tcp(
            &self,
            _: &tokio::net::TcpSocket,
            _: SocketAddr,
        ) -> std::io::Result<carrier_socket::Lease> {
            Err(std::io::ErrorKind::PermissionDenied.into())
        }

        fn udp(&self, _: &UdpSocket, _: SocketAddr) -> std::io::Result<carrier_socket::Lease> {
            Err(std::io::ErrorKind::PermissionDenied.into())
        }

        fn retire(&self) -> std::io::Result<()> {
            self.retired.store(true, Ordering::Release);
            Ok(())
        }
    }

    struct PressureDirectory(std::path::PathBuf);

    impl PressureDirectory {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "theia-actor-pressure-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for PressureDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum PressureExit {
        Retry,
        Disconnect,
        Revoke,
    }

    async fn actor_pressure_fixture(
        exit: PressureExit,
        native: Option<&mut crate::routing::wintun::Ring>,
        family: Option<u8>,
    ) {
        use crate::routing::tun_stack::flow_stack::tests::TcpComponentPeer;

        let dir = PressureDirectory::new();
        let config_path = dir.0.join("anti-dpi.toml");
        let text = include_str!("../../../../../examples/anti-dpi.toml")
            .replace("direct_egress = false", "direct_egress = true")
            .replace("ingress_mode = \"system_proxy\"", "ingress_mode = \"tun\"");
        std::fs::write(&config_path, text).unwrap();
        let candidate = Candidate::read(&config_path).unwrap();
        candidate.enroll(candidate.digest()).unwrap();
        let active = Arc::new(candidate.activate().unwrap());
        let mut store = Store::enroll(&dir.0, [3; 32]).unwrap();
        let capture = Capture {
            interface: native
                .as_ref()
                .map_or(1, |ring| ring.interface_index().unwrap()),
            source4: "192.0.2.1".parse().unwrap(),
            source6: "2001:db8::1".parse().unwrap(),
            dns4: "203.0.113.17".parse().unwrap(),
            dns6: "2001:db8:1::17".parse().unwrap(),
        };
        if exit == PressureExit::Revoke {
            assert!(family.is_some(), "revoke fixture owns one held flow");
        }
        if exit == PressureExit::Retry {
            assert!(family.is_none(), "retry fixture exercises both peers");
        }
        let mut apps = [
            TcpComponentPeer::new(
                SocketAddr::new(capture.source4, 41001),
                SocketAddr::new(capture.dns4, 53),
            ),
            TcpComponentPeer::new(
                SocketAddr::new(capture.source6, 41002),
                SocketAddr::new(capture.dns6, 53),
            ),
        ];
        let ingress = apps
            .iter_mut()
            .flat_map(|app| app.take_frames(0))
            .filter(|frame| family.is_none_or(|version| frame[0] >> 4 == version))
            .collect();
        let mut ring = PressureRing {
            ingress,
            native,
            blocked: true,
            refused: Vec::new(),
            delivered: Vec::new(),
        };
        let expected_jobs = if family.is_some() { 1 } else { 2 };
        assert_eq!(ring.ingress.len(), expected_jobs);
        let (control, _commands) = Control::channel().unwrap();
        control.set_phase(Phase::Connected);
        let runtime = Arc::new(Runtime {
            active: RwLock::new(active),
            epoch: network_scope::generation().unwrap(),
            roots: crate::pki::TrustRoots::empty(),
            resolver_slots: crate::net::probe::PriorityBudget::new(),
            flows: FlowTable::standalone(),
            tun_evidence: dpi::StandaloneEvidence::new(),
            native_tun: true,
            native_guard: Some(Arc::new(|| true)),
            native_udp_pass_rx: Default::default(),
            control: control.clone(),
        });
        let registrar = Arc::new(RefuseCarriers::default());
        let (_diagnostic_tx, diagnostic_rx) = mpsc::channel(1);
        let mut actor = Actor {
            runtime,
            registrar: registrar.clone(),
            capture,
            stack: FlowStack::new(Some(capture.source4), Some(capture.source6), 13).unwrap(),
            ring: &mut ring,
            store: &mut store,
            capture_live: &|| true,
            capture_checked: Instant::now(),
            jobs: HashMap::new(),
            flow_schedule: FlowSchedule::default(),
            counters: Default::default(),
            path: Default::default(),
            last_evidence: None,
            evidence_at: Instant::now(),
            started: Instant::now(),
            retired: false,
            diagnostic_rx,
            diagnostic_worker: None,
            diagnostic_registry: Arc::new(tun_diagnostic::Registry::new(capture)),
        };

        // These are actual DNS TCP handshake/ACK packets, not protected
        // DNS payloads. The registrar refuses every physical carrier.
        actor.tick().await.unwrap();
        assert_eq!(actor.jobs.len(), expected_jobs);
        assert_eq!(actor.path.ring_full, 1);
        let (held, bytes) = actor.stack.peek_output().unwrap().unwrap();
        let bytes = bytes.to_vec();
        if let Some(version) = family {
            assert_eq!(bytes[0] >> 4, version);
        }
        for _ in 0..2 {
            actor.tick().await.unwrap();
            let (same, packet) = actor.stack.peek_output().unwrap().unwrap();
            assert_eq!(same, held);
            assert_eq!(packet, bytes.as_slice());
        }
        assert_eq!(actor.path.ring_full, 3);
        assert_eq!(actor.ring.refused, vec![bytes.clone(); 3]);
        assert!(actor.ring.delivered.is_empty());
        actor.ring.blocked = false;
        if exit == PressureExit::Disconnect {
            control.disconnect();
            actor.run().await.unwrap();
            assert!(ring.delivered.is_empty(), "cancelled ticket was delivered");
            assert_eq!(ring.refused.len(), 3, "attempt after cancellation");
        } else if exit == PressureExit::Revoke {
            // Revoke the exact incarnation before the next drain, without
            // stopping the entire actor. Even a writable ring cannot
            // publish the stale ticket.
            actor.jobs.get(&held.flow).unwrap().cancellation.retire();
            if let Some(native) = &mut actor.ring.native {
                native.release_test_reservations();
            }
            actor.tick().await.unwrap();
            assert!(actor.jobs.is_empty());
            assert!(actor.stack.peek_output().unwrap().is_none());
            assert_eq!(
                actor.stack.commit_output(held.ticket),
                Err(StackError::Stale)
            );
            assert!(actor.ring.delivered.is_empty());
            assert_eq!(actor.ring.refused.len(), 3, "revoked ticket retried");
            control.disconnect();
            actor.run().await.unwrap();
        } else {
            if let Some(native) = &mut actor.ring.native {
                native.assert_isolated_test_interface();
                native.release_test_reservations();
            }
            // Native reclamation is asynchronous. Poll the real actor,
            // not an artificial writable flag or a new session. Bound
            // the wait; every refused attempt must keep the same ticket.
            let started = Instant::now();
            loop {
                actor.tick().await.unwrap();
                if actor.ring.delivered.len() >= 2 {
                    break;
                }
                if actor.ring.delivered.is_empty() {
                    let (same, packet) = actor.stack.peek_output().unwrap().unwrap();
                    assert_eq!(same, held);
                    assert_eq!(packet, bytes.as_slice());
                }
                assert!(
                    started.elapsed() < Duration::from_secs(2),
                    "native retry did not drain"
                );
                tokio::time::sleep(TICK).await;
            }
            assert_eq!(actor.ring.delivered.len(), 2);
            assert_eq!(actor.ring.delivered[0], bytes);
            assert_eq!(
                actor.stack.commit_output(held.ticket),
                Err(StackError::Stale)
            );
            for frame in &actor.ring.delivered {
                let family = frame[0] >> 4;
                let index = match family {
                    4 => 0,
                    6 => 1,
                    _ => panic!("unexpected IP version"),
                };
                apps[index].accept_frame(frame);
            }
            // Independent smoltcp applications accept the SYN/ACK and
            // produce the corresponding ACK. No new input was needed to
            // release the retained output on either family.
            for app in &mut apps {
                assert_eq!(app.take_frames(10).len(), 1);
                assert!(app.send_once(b""));
            }
            control.disconnect();
            actor.run().await.unwrap();
            assert_eq!(ring.delivered.len(), 2);
        }
        assert!(registrar.retired.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn full_actor_retains_output_across_pressure_and_cancels_stale_ticket() {
        timeout(Duration::from_secs(5), async {
            actor_pressure_fixture(PressureExit::Retry, None, None).await;
            actor_pressure_fixture(PressureExit::Disconnect, None, None).await;
            for family in [4, 6] {
                actor_pressure_fixture(PressureExit::Revoke, None, Some(family)).await;
            }
        })
        .await
        .expect("bounded full actor pressure fixture");
    }

    // This ignored test is run only by the existing elevated installer
    // harness after verifying the installed official DLL. It combines
    // synthetic TCP ingress with the actual production Ring output, on
    // the same native session that is deterministically saturated.
    // No OS capture, address, route, WFP or carrier is created by the actor.
    #[tokio::test]
    #[ignore = "requires verified installed Wintun on the disposable installer CI runner"]
    async fn native_full_actor_saturated_ring_cancellation() {
        use crate::routing::wintun::Driver;
        use windows_sys::{core::GUID, Win32::System::Com::CoCreateGuid};

        assert_eq!(std::env::var("CI").as_deref(), Ok("true"));
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        assert_eq!(
            std::env::var("RUNNER_ENVIRONMENT").as_deref(),
            Ok("github-hosted")
        );
        let root = std::path::PathBuf::from(std::env::var_os("ProgramFiles").unwrap())
            .join("TheiaAntiDpi");
        assert!(!root.join("setup-pending").exists());
        let manifest = std::fs::read_to_string(root.join("install.toml")).unwrap();
        let pin = manifest
            .lines()
            .find_map(|line| {
                line.strip_prefix("dll_sha256 = \"")
                    .and_then(|value| value.strip_suffix('"'))
            })
            .unwrap();
        assert_eq!(pin.len(), 64);
        let mut digest = [0; 32];
        for (i, byte) in digest.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&pin[i * 2..i * 2 + 2], 16).unwrap();
        }
        // SAFETY: the mandatory installer harness verified the official
        // package and protected installation ACLs before invocation.
        let driver = unsafe { Driver::load_verified(&root.join("wintun.dll"), digest) }.unwrap();
        let mut guid = GUID::default();
        assert_eq!(unsafe { CoCreateGuid(&mut guid) }, 0);
        let mut ring = driver.create_adapter(guid).unwrap().start().unwrap();
        let count = ring.exhaust_unsubmitted_for_test();
        for family in [4, 6] {
            timeout(
                Duration::from_secs(5),
                actor_pressure_fixture(PressureExit::Disconnect, Some(&mut ring), Some(family)),
            )
            .await
            .expect("bounded native actor pressure fixture");
            eprintln!("native actor IPv{family} saturated ring cancellation PASS count={count}");
        }
        // Both address families contend in the same actor tick as well.
        timeout(
            Duration::from_secs(5),
            actor_pressure_fixture(PressureExit::Disconnect, Some(&mut ring), None),
        )
        .await
        .expect("bounded concurrent dual-stack native actor pressure fixture");
        eprintln!("native actor dual-stack saturated ring cancellation PASS count={count}");
        // Keep the exact native session after the deterministic full-ring
        // checks; release the fixture records and prove successful retry
        // through production Ring::try_send without fresh ingress.
        timeout(
            Duration::from_secs(5),
            actor_pressure_fixture(PressureExit::Retry, Some(&mut ring), None),
        )
        .await
        .expect("bounded same-session native actor retry fixture");
        eprintln!("native actor dual-stack same-session retry PASS count={count}");

        // A separate saturated session is unnecessary: reserve the same
        // live ring again and prove per-incarnation revocation.
        for family in [4, 6] {
            let count = ring.exhaust_unsubmitted_for_test();
            timeout(
                Duration::from_secs(5),
                actor_pressure_fixture(PressureExit::Revoke, Some(&mut ring), Some(family)),
            )
            .await
            .expect("bounded native actor revocation fixture");
            eprintln!("native actor IPv{family} saturated ring revocation PASS count={count}");
        }
        // EndSession closes the exact native session; the installer
        // parent independently checks adapter removal.
        drop(ring);
    }

    // Exercise the same guarded Pass copy loop as production using native
    // loopback TCP and the real FlowLease, without machine-wide TUN/Guard.
    // The test authority is local to this fixture, not OS admission evidence.
    async fn native_tcp_reverse_fixture(bind: &str, response_len: usize, revoke: bool) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind(bind).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (origin, accepted) = timeout(Duration::from_secs(2), async {
            tokio::join!(TcpStream::connect(address), listener.accept())
        })
        .await
        .expect("bounded loopback connection");
        let origin = origin.unwrap();
        let (mut peer, _) = accepted.unwrap();
        let key = FlowKey {
            source: origin.local_addr().unwrap(),
            destination: address,
            transport: Transport::Tcp,
            interface: 1,
        };
        let target = match address.ip() {
            IpAddr::V4(ip) => Address::V4(ip.octets()),
            IpAddr::V6(ip) => Address::V6(ip.octets()),
        };
        let authority = PolicyState::standalone([8; 32], Arc::new(|| true), false);
        authority.set_enabled(false);
        let table = FlowTable::standalone();
        let flow = table
            .begin_native_target_pinned(
                authority.pin([8; 32]).unwrap(),
                key,
                target,
                PacketAction::Pass,
            )
            .unwrap();
        let live = || flow.check_live(PacketAction::Pass).is_ok();
        let uploaded = AtomicU64::new(0);
        let downloaded = AtomicU64::new(0);
        let request = *b"theia-fixture-01";
        let response: Vec<u8> = (0..response_len).map(|i| (i % 251) as u8).collect();
        let (mut actor, relay) = tokio::io::duplex(PIPE);
        let (received_tx, received_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();

        let remote = async {
            let mut observed = [0; 16];
            peer.read_exact(&mut observed).await.unwrap();
            assert_eq!(observed, request);
            received_tx.send(()).unwrap();
            release_rx.await.unwrap();
            if revoke {
                // OS may accept a write before noticing the remote close.
                // Neither outcome permits the relay to publish a byte.
                let _ = peer.write_all(&response).await;
                return;
            }
            peer.write_all(&response).await.unwrap();
            peer.shutdown().await.unwrap();
            let mut extra = [0; 1];
            assert_eq!(
                peer.read(&mut extra).await.unwrap(),
                0,
                "unexpected repeated upload"
            );
        };
        let application = async {
            actor.write_all(&request).await.unwrap();
            received_rx.await.unwrap();
            // The peer is gated until after a real Pending read. This
            // reproduces the no-new-application-input reverse boundary.
            let hint = Arc::new(PipeReady::default());
            let waker = Waker::from(hint.clone());
            {
                let mut cx = Context::from_waker(&waker);
                let mut buf = [0; 1];
                let mut read = ReadBuf::new(&mut buf);
                assert!(Pin::new(&mut actor)
                    .poll_read(&mut cx, &mut read)
                    .is_pending());
            }
            assert!(!hint.pending());
            if revoke {
                flow.retire();
            }
            release_tx.send(()).unwrap();
            while !hint.pending() {
                tokio::task::yield_now().await;
            }
            let mut actual = Vec::new();
            let limit = if revoke { 1 } else { response_len as u64 + 1 };
            (&mut actor)
                .take(limit)
                .read_to_end(&mut actual)
                .await
                .unwrap();
            if revoke {
                assert!(actual.is_empty(), "revoked reply was delivered");
            } else {
                assert_eq!(actual, response);
                actor.shutdown().await.unwrap();
            }
        };
        let forwarding = flow.guard(copy_pass_tcp_counted(
            relay,
            origin,
            &flow,
            &live,
            &uploaded,
            &downloaded,
        ));
        let (result, (), ()) = timeout(Duration::from_secs(5), async {
            tokio::join!(forwarding, remote, application)
        })
        .await
        .expect("bounded native TCP reverse fixture");
        assert_eq!(uploaded.load(Ordering::Relaxed), request.len() as u64);
        if revoke {
            assert!(matches!(
                result,
                Err(ClientError::Open(ErrorCode::PolicyDenied))
            ));
            assert_eq!(downloaded.load(Ordering::Relaxed), 0);
        } else {
            result.unwrap();
            assert_eq!(downloaded.load(Ordering::Relaxed), response.len() as u64);
            assert_eq!(flow.actual_action().unwrap(), Some(PacketAction::Pass));
        }
    }

    #[tokio::test]
    async fn native_guarded_relay_returns_delayed_exact_tcp_bytes_on_both_families() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            native_tcp_reverse_fixture(bind, 16, false).await;
            native_tcp_reverse_fixture(bind, PIPE * 2 + 17, false).await;
        }
    }

    #[tokio::test]
    async fn native_guarded_relay_refuses_reverse_bytes_after_flow_retirement() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            native_tcp_reverse_fixture(bind, 16, true).await;
        }
    }

    async fn native_tcp_actor_pump_fixture(
        bind: &str,
        response_len: usize,
        lane: u8,
        all_uploaded: Option<&tokio::sync::Barrier>,
    ) {
        use crate::routing::tun_stack::flow_stack::tests::TcpComponentPeer;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind(bind).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (origin, accepted) = timeout(Duration::from_secs(2), async {
            tokio::join!(TcpStream::connect(address), listener.accept())
        })
        .await
        .expect("bounded native connect");
        let origin = origin.unwrap();
        let (mut remote, _) = accepted.unwrap();
        let (src, dst): (IpAddr, IpAddr) = if address.is_ipv4() {
            (
                "192.0.2.1".parse().unwrap(),
                "203.0.113.17".parse().unwrap(),
            )
        } else {
            (
                "2001:db8::1".parse().unwrap(),
                "2001:db8:1::17".parse().unwrap(),
            )
        };
        let key = FlowKey {
            source: SocketAddr::new(src, 41000),
            destination: SocketAddr::new(dst, address.port()),
            transport: Transport::Tcp,
            interface: 1,
        };
        let target = match address.ip() {
            IpAddr::V4(ip) => Address::V4(ip.octets()),
            IpAddr::V6(ip) => Address::V6(ip.octets()),
        };
        let authority = PolicyState::standalone([8; 32], Arc::new(|| true), false);
        authority.set_enabled(false);
        let table = FlowTable::standalone();
        let flow = table
            .begin_native_target_pinned(
                authority.pin([8; 32]).unwrap(),
                key,
                target,
                PacketAction::Pass,
            )
            .unwrap();
        let check = |payload| {
            flow.check_native_io(key, [8; 32], PacketAction::Pass, payload)
                .unwrap()
        };
        let live = || flow.check_live(PacketAction::Pass).is_ok();
        let uploaded = AtomicU64::new(0);
        let downloaded = AtomicU64::new(0);
        let mut request = *b"theia-fixture-02";
        request[15] = lane;
        let response: Vec<u8> = (0..response_len)
            .map(|i| ((i + usize::from(lane - b'2')) % 251) as u8)
            .collect();
        let (pipe, relay) = tokio::io::duplex(PIPE);
        let (_unused_sender, ready) = oneshot::channel();
        let mut job = TcpJob {
            task: None,
            ready,
            permit: None,
            pump: TcpPump::new(pipe),
            created_at: Instant::now(),
            finished: None,
        };
        let (received_tx, mut received_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();

        let peer = async {
            let mut observed = [0; 16];
            remote.read_exact(&mut observed).await.unwrap();
            assert_eq!(observed, request);
            // No lane can release its response until every independent
            // native peer has observed its complete request.
            if let Some(barrier) = all_uploaded {
                barrier.wait().await;
            }
            received_tx.send(()).unwrap();
            release_rx.await.unwrap();
            remote.write_all(&response).await.unwrap();
            remote.shutdown().await.unwrap();
            let mut extra = [0; 1];
            assert_eq!(remote.read(&mut extra).await.unwrap(), 0);
        };
        let application = async {
            let mut stack = FlowStack::new(
                src.is_ipv4().then_some(src),
                src.is_ipv6().then_some(src),
                13,
            )
            .unwrap();
            let mut app = TcpComponentPeer::new(key.source, key.destination);
            let mut path = PathEvidence::default();
            let mut id = None;
            let mut sent = false;
            let mut closed = false;
            let mut actual = Vec::new();
            let mut release = Some(release_tx);
            let mut schedule = FlowSchedule::default();
            let mut ms = 0i64;
            loop {
                // Scripted packet clock; OS socket readiness remains real.
                app.exchange(
                    &mut stack,
                    ms,
                    |new_id, tuple| {
                        assert!(id.replace(new_id).is_none());
                        assert_eq!(tuple.source, key.source);
                        assert_eq!(tuple.destination, key.destination);
                        check(false);
                    },
                    |_, frame| {
                        let actual = native_reply_meta(key, frame).unwrap();
                        check(actual.payload_len != 0);
                    },
                );
                if !sent {
                    sent = app.send_once(&request);
                }
                if let Some(id) = id {
                    let preferred = tcp_reply_ready(
                        job.pump.pipe_read_ready.pending(),
                        job.pump.down.is_empty(),
                        job.pump.download_eof,
                        stack.has_pending_output_capacity(id),
                    )
                    .then_some(id);
                    for selected in schedule.batch(&stack.ids(), preferred, FlowId::incarnation) {
                        assert_eq!(selected, id);
                        check(false);
                        // A final ACK may close the stack after the pump
                        // has already delivered EOF in both directions.
                        if !job.pump.drained() {
                            job.pump_admitted(&mut stack, selected, &mut path).unwrap();
                        }
                    }
                }
                if release.is_some() && received_rx.try_recv().is_ok() {
                    assert_eq!(path.tcp_upload_bytes, 16);
                    assert_eq!(path.tcp_download_bytes, 0);
                    release.take().unwrap().send(()).unwrap();
                }
                let mut chunk = [0; MTU];
                let n = app.receive(&mut chunk);
                actual.extend_from_slice(&chunk[..n]);
                assert!(actual.len() <= response.len(), "duplicate return bytes");
                if !closed && sent && app.receive_eof() {
                    assert_eq!(actual, response);
                    app.close();
                    closed = true;
                }
                if closed && job.pump.upload_eof && job.pump.download_eof {
                    assert!(release.is_none());
                    assert_eq!(path.tcp_download_bytes, response.len() as u64);
                    assert_eq!(path.tcp_staged_bytes, response.len() as u64);
                    assert_eq!(actual, response);
                    break;
                }
                ms += 20;
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let forwarding = flow.guard(copy_pass_tcp_counted(
            relay,
            origin,
            &flow,
            &live,
            &uploaded,
            &downloaded,
        ));
        let (result, (), ()) = timeout(Duration::from_secs(5), async {
            tokio::join!(forwarding, peer, application)
        })
        .await
        .expect("bounded native TCP + production actor pump");
        result.unwrap();
        assert_eq!(uploaded.load(Ordering::Relaxed), 16);
        assert_eq!(downloaded.load(Ordering::Relaxed), response.len() as u64);
    }

    #[tokio::test]
    async fn native_guarded_relay_through_production_tcp_actor_pump_and_l3_stack() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            native_tcp_actor_pump_fixture(bind, 16, b'2', None).await;
            native_tcp_actor_pump_fixture(bind, PIPE * 2 + 17, b'2', None).await;
        }
    }

    #[tokio::test]
    async fn native_tcp_actor_pumps_release_concurrent_dual_stack_replies() {
        let uploaded = tokio::sync::Barrier::new(4);
        // Keep the original single-lane cases; additionally overlap four
        // actual carrier/duplex/stack paths with lane-specific exact bytes.
        // This is component concurrency, not one shared privileged actor.
        tokio::join!(
            native_tcp_actor_pump_fixture("127.0.0.1:0", 16, b'3', Some(&uploaded)),
            native_tcp_actor_pump_fixture("[::1]:0", PIPE * 2 + 17, b'4', Some(&uploaded)),
            native_tcp_actor_pump_fixture("127.0.0.1:0", PIPE * 2 + 29, b'5', Some(&uploaded)),
            native_tcp_actor_pump_fixture("[::1]:0", 31, b'6', Some(&uploaded)),
        );
    }

    #[test]
    fn path_evidence_is_bounded_and_classifies_ingress_rejections() {
        let mut path = PathEvidence {
            invalid: u64::MAX,
            ..Default::default()
        };
        for error in [
            StackError::Invalid,
            StackError::Unsupported,
            StackError::Capacity,
            StackError::Backpressure,
            StackError::Closed,
            StackError::Stack,
            StackError::Stale,
        ] {
            path.ingest_rejected(error);
        }
        assert_eq!(path.invalid, u64::MAX);
        assert_eq!(path.unsupported, 1);
        assert_eq!(path.pressure, 2);
        assert_eq!(path.closed, 1);
        assert_eq!(path.worker_failed, 0);
    }

    #[test]
    fn job_failure_evidence_preserves_aggregate_and_distinguishes_retirement() {
        let mut path = PathEvidence::default();
        for reason in [
            JobFailure::NotLive,
            JobFailure::Expired,
            JobFailure::TcpStep,
            JobFailure::UdpStep,
            JobFailure::DnsStep,
            JobFailure::DnsStep,
        ] {
            path.record_job_failure(reason);
        }
        assert_eq!(path.worker_failed, 6);
        assert_eq!(path.job_not_live, 1);
        assert_eq!(path.job_expired, 1);
        assert_eq!(path.tcp_step_failed, 1);
        assert_eq!(path.udp_step_failed, 1);
        assert_eq!(path.dns_step_failed, 2);
        path.worker_failed = u64::MAX;
        path.dns_step_failed = u64::MAX;
        path.record_job_failure(JobFailure::DnsStep);
        assert_eq!(path.worker_failed, u64::MAX);
        assert_eq!(path.dns_step_failed, u64::MAX);
    }

    #[test]
    fn dns_prepare_evidence_separates_worker_from_scheduling() {
        let mut path = PathEvidence::default();
        let start = Instant::now();
        path.record_dns_prepare(
            start,
            start + Duration::from_millis(10),
            start + Duration::from_millis(30),
            start + Duration::from_millis(60),
        );
        assert_eq!(path.dns_max_prepare_ms, 60);
        assert_eq!(path.dns_max_queue_ms, 10);
        assert_eq!(path.dns_max_worker_ms, 20);
        assert_eq!(path.dns_max_observe_ms, 30);
        path.record_dns_prepare(
            start,
            start + Duration::from_millis(2),
            start + Duration::from_millis(42),
            start + Duration::from_millis(43),
        );
        assert_eq!(path.dns_max_prepare_ms, 60);
        assert_eq!(path.dns_max_queue_ms, 10);
        assert_eq!(path.dns_max_worker_ms, 40);
        assert_eq!(path.dns_max_observe_ms, 30);
    }

    #[test]
    fn ring_quantum_always_allows_first_attempt_and_bounds_followups() {
        assert!(!ring_quantum_exhausted(0, Duration::from_secs(1)));
        assert!(!ring_quantum_exhausted(
            1,
            RING_QUANTUM - Duration::from_millis(1)
        ));
        assert!(ring_quantum_exhausted(1, RING_QUANTUM));
        assert!(ring_quantum_exhausted(3, Duration::from_secs(1)));
    }

    #[test]
    fn tick_evidence_tracks_overruns_and_saturates() {
        let mut path = PathEvidence::default();
        path.record_tick(Duration::from_millis(99));
        assert_eq!(path.max_tick_ms, 99);
        assert_eq!(path.slow_ticks, 0);
        path.record_tick(Duration::from_millis(100));
        path.record_tick(Duration::from_millis(200));
        path.record_tick(Duration::from_millis(10));
        assert_eq!(path.max_tick_ms, 200);
        assert_eq!(path.slow_ticks, 2);
        path.slow_ticks = u64::MAX;
        path.record_tick(Duration::from_millis(100));
        assert_eq!(path.slow_ticks, u64::MAX);
    }

    #[tokio::test]
    async fn duplex_reply_wake_survives_without_new_application_input() {
        use tokio::io::AsyncWriteExt;
        let (mut actor, mut relay) = tokio::io::duplex(16);
        let hint = Arc::new(PipeReady::default());
        let wake = Waker::from(hint.clone());
        let mut cx = Context::from_waker(&wake);
        let mut bytes = [0; 16];
        let mut read = ReadBuf::new(&mut bytes);
        assert!(Pin::new(&mut actor)
            .poll_read(&mut cx, &mut read)
            .is_pending());
        assert!(!hint.pending());
        relay.write_all(b"reply").await.unwrap();
        assert!(hint.pending());
        hint.begin_poll();
        assert!(!hint.pending());
        let mut read = ReadBuf::new(&mut bytes);
        assert!(Pin::new(&mut actor)
            .poll_read(&mut cx, &mut read)
            .is_ready());
        assert_eq!(read.filled(), b"reply");
        let mut read = ReadBuf::new(&mut bytes);
        assert!(Pin::new(&mut actor)
            .poll_read(&mut cx, &mut read)
            .is_pending());
        drop(relay);
        assert!(hint.pending());
    }

    #[tokio::test]
    async fn duplex_backpressure_wake_survives_until_next_actor_poll() {
        use tokio::io::AsyncReadExt;
        let (mut actor, mut relay) = tokio::io::duplex(4);
        let hint = Arc::new(PipeReady::default());
        let wake = Waker::from(hint.clone());
        let mut cx = Context::from_waker(&wake);
        assert!(matches!(
            Pin::new(&mut actor).poll_write(&mut cx, b"full"),
            Poll::Ready(Ok(4))
        ));
        assert!(Pin::new(&mut actor).poll_write(&mut cx, b"x").is_pending());
        assert!(!hint.pending());
        let mut bytes = [0; 4];
        relay.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"full");
        assert!(hint.pending());
        hint.begin_poll();
        assert!(!hint.pending());
        assert!(matches!(
            Pin::new(&mut actor).poll_write(&mut cx, b"x"),
            Poll::Ready(Ok(1))
        ));
        assert_eq!(relay.read_u8().await.unwrap(), b'x');
    }

    #[test]
    fn tcp_reply_priority_tracks_read_wake_and_staged_capacity() {
        assert!(tcp_reply_ready(true, true, false, false));
        assert!(!tcp_reply_ready(true, true, true, true));
        assert!(tcp_reply_ready(false, false, false, true));
        assert!(!tcp_reply_ready(true, false, false, false));
        assert!(!tcp_reply_ready(false, true, false, true));
    }

    #[test]
    fn pending_tcp_permit_is_ready_before_relay_completion() {
        let (sender, mut ready) = oneshot::channel();
        assert!(!tcp_permit_ready(&ready, false));
        sender.send(7u64).unwrap();
        assert!(tcp_permit_ready(&ready, false));
        assert!(!tcp_permit_ready(&ready, true));
        assert_eq!(ready.try_recv(), Ok(7));
        assert!(!tcp_permit_ready(&ready, true));
    }

    #[test]
    fn ready_replies_share_priority_without_new_arrival_starvation() {
        let now = Instant::now();
        let later = now + Duration::from_millis(1);
        assert_eq!(
            preferred_ready(
                [(1, 1, now), (2, 2, later), (3, 2, now)].into_iter(),
                &mut false
            ),
            [Some(3), Some(1)]
        );
        assert_eq!(
            preferred_ready(
                [(2, 2, later), (3, 2, later + Duration::from_millis(1))].into_iter(),
                &mut false
            ),
            [Some(2), None]
        );
        assert_eq!(
            preferred_ready(std::iter::empty::<(u64, u8, Instant)>(), &mut false),
            [None, None]
        );
    }

    #[test]
    fn single_scan_ready_selection_matches_independent_two_pass_reference() {
        let now = Instant::now();
        // All 3^6 priority assignments, including idle, and 2^6 age
        // assignments, including ties. Keep the prior selection as the oracle.
        for mut priorities in 0u32..729 {
            let priority: [u8; 6] = std::array::from_fn(|_| {
                let p = (priorities % 3) as u8;
                priorities /= 3;
                p
            });
            for ages in 0u32..64 {
                let ready: [(usize, u8, Instant); 6] = std::array::from_fn(|i| {
                    (
                        i,
                        priority[i],
                        now + Duration::from_millis(u64::from((ages >> i) & 1)),
                    )
                });
                let expected = [2, 1].map(|wanted| {
                    ready
                        .iter()
                        .copied()
                        .filter(|(_, p, _)| *p == wanted)
                        .max_by_key(|(_, p, time)| (*p, std::cmp::Reverse(*time)))
                        .map(|(id, _, _)| id)
                });
                assert_eq!(preferred_ready(ready.into_iter(), &mut false), expected);
            }
        }
    }

    #[test]
    fn dns_completion_burst_cannot_monopolize_reserved_reply_slot() {
        let now = Instant::now();
        let older = now - Duration::from_millis(1);
        let mut schedule = FlowSchedule::default();
        let ids: Vec<u64> = (1..=31).collect();
        let mut visited = std::collections::BTreeSet::new();
        // Twenty-nine older DNS replies cannot consume the data-reply
        // turn; neither may continuously ready data starve DNS.
        for tick in 0..16 {
            let ready = (1..=29)
                .map(|id| (id, 3, older))
                .chain([(30, 2, now), (31, 1, now)]);
            let preferred = preferred_ready(ready, &mut schedule.dns_reply_turn);
            assert_eq!(
                preferred,
                [Some(if tick % 2 == 0 { 30 } else { 29 }), Some(31)]
            );
            let batch = schedule.batch(&ids, preferred.into_iter().flatten(), |id| id);
            assert_eq!(&batch[..2], &[preferred[0].unwrap(), 31]);
            assert!(batch.len() <= COOPERATIVE_BATCH);
            visited.extend(batch);
        }
        assert_eq!(visited.into_iter().collect::<Vec<_>>(), ids);
        let mut turn = true;
        assert_eq!(
            preferred_ready([(30, 2, now)].into_iter(), &mut turn),
            [Some(30), None]
        );
        assert!(turn);
        assert_eq!(
            preferred_ready([(29, 3, now)].into_iter(), &mut turn),
            [Some(29), None]
        );
        assert!(turn);
    }

    #[test]
    fn bounded_schedule_preserves_fairness_with_continuously_preferred_flow() {
        let ids: Vec<u64> = (1..=31).collect();
        let mut schedule = FlowSchedule::default();
        let mut visited = std::collections::BTreeSet::new();
        for _ in 0..11 {
            let batch = schedule.batch(&ids, Some(31), |id| id);
            assert!(batch.len() <= COOPERATIVE_BATCH);
            assert_eq!(batch.first(), Some(&31));
            assert_eq!(
                batch
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len(),
                batch.len()
            );
            visited.extend(batch);
        }
        assert_eq!(visited.into_iter().collect::<Vec<_>>(), ids);
    }

    #[test]
    fn reply_and_input_slots_preserve_bounded_fair_sweep() {
        let ids: Vec<u64> = (1..=31).collect();
        let mut schedule = FlowSchedule::default();
        let mut visited = std::collections::BTreeSet::new();
        for _ in 0..16 {
            let batch = schedule.batch(&ids, [31, 30], |id| id);
            assert!(batch.len() <= COOPERATIVE_BATCH);
            assert_eq!(&batch[..2], &[31, 30]);
            assert_eq!(
                batch
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len(),
                batch.len()
            );
            visited.extend(batch);
        }
        assert_eq!(visited.into_iter().collect::<Vec<_>>(), ids);
        let batch = schedule.batch(&ids, [31, 31], |id| id);
        assert_eq!(batch.iter().filter(|&&id| id == 31).count(), 1);
    }

    #[test]
    fn bounded_schedule_handles_removed_cursor_and_new_incarnations() {
        let mut schedule = FlowSchedule {
            cursor: 4,
            ceiling: 9,
            dns_reply_turn: false,
        };
        assert_eq!(
            schedule.batch(&[1, 3, 5, 6, 9, 10], Some(1), |id| id),
            vec![1, 5, 6, 9]
        );
        assert_eq!(schedule.cursor, 9);
        assert_eq!(
            schedule.batch(&[1, 3, 5, 6, 10, 11], Some(9), |id| id),
            vec![1, 3, 5, 6]
        );
        assert_eq!(schedule.batch(&[11], Some(11), |id| id), vec![11]);
        assert!(schedule.batch::<u64>(&[], None, |id| id).is_empty());
    }

    #[test]
    fn arrivals_above_sweep_ceiling_cannot_starve_old_incarnations() {
        let mut schedule = FlowSchedule::default();
        let mut visits = 0;
        for newest in 10..50 {
            let ids = [1, 2, 3, 4, 5, newest];
            let batch = schedule.batch(&ids, Some(newest), |id| id);
            assert!(batch.len() <= COOPERATIVE_BATCH);
            if batch.contains(&1) {
                visits += 1;
            }
        }
        assert!(visits >= 10);
    }

    #[tokio::test]
    async fn actor_batches_offer_a_cooperative_boundary() {
        use std::future::Future;
        let (control, _commands) = Control::channel().unwrap();
        for index in 0..WORK {
            let mut work = Box::pin(cooperate(index, &control));
            let first = std::future::poll_fn(|cx| Poll::Ready(work.as_mut().poll(cx))).await;
            assert_eq!(
                first.is_pending(),
                index != 0 && index.is_multiple_of(COOPERATIVE_BATCH)
            );
            match first {
                Poll::Pending => assert!(work.await),
                Poll::Ready(may_continue) => assert!(may_continue),
            }
        }
    }

    #[tokio::test]
    async fn cancelled_cleanup_retains_worker_handle_until_join() {
        let (entered, entered_rx) = oneshot::channel();
        let (leave, leave_rx) = std::sync::mpsc::channel();
        let worker = tokio::task::spawn_blocking(move || {
            entered.send(()).unwrap();
            leave_rx.recv().unwrap();
        });
        let mut task = Some(worker);
        entered_rx.await.unwrap();
        // Blocking tasks cannot be interrupted after starting. Dropping
        // the cleanup future must not detach the still-running worker.
        let result = timeout(Duration::from_millis(10), cancel(&mut task)).await;
        assert!(result.is_err());
        assert!(task.as_ref().is_some_and(|worker| !worker.is_finished()));
        leave.send(()).unwrap();
        cancel(&mut task).await.unwrap();
        assert!(task.is_none());
    }

    #[tokio::test]
    async fn panicked_worker_is_not_successful_cleanup() {
        let mut task: Option<JoinHandle<()>> =
            Some(tokio::spawn(async { panic!("worker failure") }));
        // Observe the actual panic, not a race with abort before first poll.
        while !task.as_ref().unwrap().is_finished() {
            tokio::task::yield_now().await;
        }
        assert_eq!(cancel(&mut task).await, Err(ClientError::Io));
        assert!(task.is_none());
    }
}
