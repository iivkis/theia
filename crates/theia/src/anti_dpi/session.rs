//! Bounded owner commands shared by the standalone TUI and protected IPC.
//! Mutation is bound to the exact process instance and active policy revision.
use super::{
    authority::Candidate,
    diagnostic::{CellResult, Plan, Report},
};
use crate::config::ConfigError;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering},
    mpsc, Arc, Mutex,
};
use tokio::sync::mpsc as async_mpsc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Starting,
    Connected,
    Stopping,
    Stopped,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Binding {
    pub instance: [u8; 32],
    pub revision: u64,
    pub digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Default)]
struct Publication {
    revision: u64,
    digest: [u8; 32],
    admitting: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Status {
    pub phase: Phase,
    pub revision: u64,
    pub binding: Binding,
    pub admitting: bool,
    pub accepted: u64,
    pub active: u64,
    pub errors: u64,
    pub uploaded: u64,
    pub downloaded: u64,
}

/// Observed native actor jobs, including DNS and pending transport jobs.
/// Counts are not peer deliveries or the system-proxy relay counters.
#[cfg(all(windows, target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TunCounters {
    pub active: u64,
    pub created: u64,
    pub rejected: u64,
    // At the local packet-ring boundary, not application or wire bytes.
    pub received_packets: u64,
    pub received_bytes: u64,
    pub injected_packets: u64,
    pub injected_bytes: u64,
    pub strategy_prepared: [u64; 6],
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl TunCounters {
    pub(crate) fn receive_packet(&mut self, bytes: usize) {
        self.received_packets = self.received_packets.saturating_add(1);
        self.received_bytes = self.received_bytes.saturating_add(bytes as u64);
    }
    pub(crate) fn inject_packet(&mut self, bytes: usize) {
        self.injected_packets = self.injected_packets.saturating_add(1);
        self.injected_bytes = self.injected_bytes.saturating_add(bytes as u64);
    }
    pub(crate) fn parse(text: &str) -> Option<Self> {
        fn count(raw: &str) -> Option<u64> {
            let value: u64 = raw.parse().ok()?;
            (value.to_string() == raw).then_some(value)
        }
        let mut fields = text.split(' ');
        let result = Self {
            active: count(fields.next()?)?,
            created: count(fields.next()?)?,
            rejected: count(fields.next()?)?,
            received_packets: count(fields.next()?)?,
            received_bytes: count(fields.next()?)?,
            injected_packets: count(fields.next()?)?,
            injected_bytes: count(fields.next()?)?,
            strategy_prepared: [
                count(fields.next()?)?,
                count(fields.next()?)?,
                count(fields.next()?)?,
                count(fields.next()?)?,
                count(fields.next()?)?,
                count(fields.next()?)?,
            ],
        };
        (fields.next().is_none()
            && result.active <= result.created
            && result.active <= 4096
            && result.received_bytes >= result.received_packets
            && result.injected_bytes >= result.injected_packets
            && (result.received_packets != 0 || result.received_bytes == 0)
            && (result.injected_packets != 0 || result.injected_bytes == 0))
            .then_some(result)
    }
    pub(crate) fn wire(self) -> String {
        let [a, b, c, d, e, f] = self.strategy_prepared;
        format!(
            "{} {} {} {} {} {} {} {a} {b} {c} {d} {e} {f}",
            self.active,
            self.created,
            self.rejected,
            self.received_packets,
            self.received_bytes,
            self.injected_packets,
            self.injected_bytes
        )
    }
}

pub(crate) enum DiagnosticUpdate {
    Cells(Vec<CellResult>),
    Done(Result<Report, String>),
}

pub(crate) struct Job {
    pub plan: Plan,
    pub confirmation: [u8; 32],
    pub binding: Binding,
    pub cancel: Arc<AtomicBool>,
    pub updates: mpsc::Sender<DiagnosticUpdate>,
}

pub(crate) enum Command {
    Diagnose(Job),
    Apply {
        prior: Binding,
        candidate: Candidate,
        expected: [u8; 32],
        reply: mpsc::Sender<Result<(), String>>,
    },
    Disconnect {
        prior: Binding,
        reply: mpsc::Sender<Result<(), String>>,
        ack: tokio::sync::oneshot::Receiver<()>,
    },
}

pub(crate) type DisconnectReceipt = (
    mpsc::Receiver<Result<(), String>>,
    tokio::sync::oneshot::Sender<()>,
);

pub(crate) struct Control {
    phase: AtomicU8,
    pub(crate) stop: AtomicBool,
    commands: async_mpsc::Sender<Command>,
    instance: [u8; 32],
    publication: Mutex<Publication>,
    #[cfg(all(windows, target_arch = "x86_64"))]
    tun_snapshot: Mutex<Option<(Binding, TunCounters, std::time::Instant)>>,
    accepted: AtomicU64,
    active: AtomicU64,
    errors: AtomicU64,
    pub(crate) uploaded: AtomicU64,
    pub(crate) downloaded: AtomicU64,
    pub(crate) modify_meter: Arc<crate::traffic::Counters>,
    // Count prepared production relays, not attempts/probe outcomes,
    // successful delivery, or the effectiveness of a strategy.
    strategy_prepared: [AtomicU64; 6],
}

impl Control {
    pub(crate) fn channel() -> Result<(Arc<Self>, async_mpsc::Receiver<Command>), ConfigError> {
        use ring::rand::SecureRandom as _;
        let mut instance = [0; 32];
        ring::rand::SystemRandom::new()
            .fill(&mut instance)
            .map_err(|_| super::invalid("anti_dpi.owner", "cannot create instance nonce"))?;
        let (commands, receiver) = async_mpsc::channel(1);
        Ok((
            Arc::new(Self {
                phase: AtomicU8::new(0),
                stop: AtomicBool::new(false),
                commands,
                instance,
                publication: Mutex::new(Publication::default()),
                #[cfg(all(windows, target_arch = "x86_64"))]
                tun_snapshot: Mutex::new(None),
                accepted: AtomicU64::new(0),
                active: AtomicU64::new(0),
                errors: AtomicU64::new(0),
                uploaded: AtomicU64::new(0),
                downloaded: AtomicU64::new(0),
                modify_meter: Arc::new(crate::traffic::Counters::new()),
                strategy_prepared: std::array::from_fn(|_| AtomicU64::new(0)),
            }),
            receiver,
        ))
    }

    pub(crate) fn set_phase(&self, phase: Phase) {
        self.phase.store(
            match phase {
                Phase::Starting => 0,
                Phase::Connected => 1,
                Phase::Stopping => 2,
                Phase::Stopped => 3,
                Phase::Failed => 4,
            },
            Ordering::Release,
        );
    }

    pub(crate) fn phase(&self) -> Phase {
        match self.phase.load(Ordering::Acquire) {
            0 => Phase::Starting,
            1 => Phase::Connected,
            2 => Phase::Stopping,
            3 => Phase::Stopped,
            _ => Phase::Failed,
        }
    }

    pub(crate) fn ready(&self) -> bool {
        self.phase() == Phase::Connected && !self.stop.load(Ordering::Acquire)
    }

    pub(crate) fn disconnect(&self) {
        self.stop.store(true, Ordering::Release);
    }

    pub(crate) fn status(&self) -> Status {
        let publication = self
            .publication
            .lock()
            .map(|state| *state)
            .unwrap_or_default();
        let modify = self.modify_meter.snapshot();
        Status {
            phase: self.phase(),
            revision: publication.revision,
            binding: Binding {
                instance: self.instance,
                revision: publication.revision,
                digest: publication.digest,
            },
            admitting: self.ready() && publication.admitting,
            accepted: self.accepted.load(Ordering::Relaxed),
            active: self.active.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            uploaded: self
                .uploaded
                .load(Ordering::Relaxed)
                .saturating_add(modify.upload),
            downloaded: self
                .downloaded
                .load(Ordering::Relaxed)
                .saturating_add(modify.download),
        }
    }

    fn note_prepared(&self, index: usize) {
        let _ = self.strategy_prepared[index].fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |value| Some(value.saturating_add(1)),
        );
    }
    pub(crate) fn note_tcp_prepared(&self, strategy: crate::routing::dpi::Strategy) {
        use crate::routing::dpi::Strategy;
        self.note_prepared(match strategy {
            Strategy::Header => 0,
            Strategy::Middle => 1,
            Strategy::Balanced => 2,
        });
    }
    pub(crate) fn note_udp_prepared(&self, strategy: crate::routing::dpi::UdpStrategy) {
        use crate::{quic_core::wire::Version, routing::dpi::UdpStrategy};
        self.note_prepared(match strategy {
            UdpStrategy::Quic(Version::V1) => 3,
            UdpStrategy::Quic(Version::V2) => 4,
            UdpStrategy::StunBinding(_) => 5,
        });
    }
    pub(crate) fn strategy_counts(&self) -> [u64; 6] {
        std::array::from_fn(|i| self.strategy_prepared[i].load(Ordering::Relaxed))
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn publish_tun_counters(&self, mut counters: TunCounters) {
        counters.strategy_prepared = self.strategy_counts();
        let status = self.status();
        if let Ok(mut snapshot) = self.tun_snapshot.lock() {
            *snapshot =
                status
                    .admitting
                    .then_some((status.binding, counters, std::time::Instant::now()));
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn clear_tun_counters(&self) {
        if let Ok(mut snapshot) = self.tun_snapshot.lock() {
            *snapshot = None;
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(crate) fn tun_counters(&self, binding: Binding) -> Option<TunCounters> {
        let status = self.status();
        if !status.admitting || status.binding != binding {
            return None;
        }
        let (owner, counters, at) = (*self.tun_snapshot.lock().ok()?)?;
        if owner != binding || at.elapsed() > std::time::Duration::from_secs(2) {
            return None;
        }
        let after = self.status();
        (after.admitting && after.binding == binding).then_some(counters)
    }

    pub(crate) fn diagnose(
        &self,
        plan: Plan,
        cancel: Arc<AtomicBool>,
        updates: mpsc::Sender<DiagnosticUpdate>,
    ) -> Result<(), ConfigError> {
        self.diagnose_bound(self.status().binding, plan, cancel, updates)
    }

    pub(crate) fn diagnose_bound(
        &self,
        binding: Binding,
        plan: Plan,
        cancel: Arc<AtomicBool>,
        updates: mpsc::Sender<DiagnosticUpdate>,
    ) -> Result<(), ConfigError> {
        if !self.matches(binding) {
            return Err(super::invalid(
                "diagnostic.owner",
                "owner is not connected or changed",
            ));
        }
        let confirmation = plan.digest();
        self.commands
            .try_send(Command::Diagnose(Job {
                plan,
                confirmation,
                binding,
                cancel,
                updates,
            }))
            .map_err(|_| super::invalid("diagnostic.owner", "owner command queue busy or closed"))
    }

    pub(crate) fn publication(&self, revision: u64, digest: [u8; 32], admitting: bool) {
        if let Ok(mut state) = self.publication.lock() {
            *state = Publication {
                revision,
                digest,
                admitting,
            };
        }
    }

    pub(crate) fn matches(&self, binding: Binding) -> bool {
        self.ready() && binding.revision != 0 && self.status().binding == binding
    }

    pub(crate) fn apply(
        &self,
        candidate: Candidate,
    ) -> Result<mpsc::Receiver<Result<(), String>>, ConfigError> {
        self.apply_bound(self.status().binding, candidate)
    }

    pub(crate) fn apply_bound(
        &self,
        prior: Binding,
        candidate: Candidate,
    ) -> Result<mpsc::Receiver<Result<(), String>>, ConfigError> {
        if !self.matches(prior) {
            return Err(super::invalid(
                "anti_dpi.owner",
                "stale instance or policy binding",
            ));
        }
        let expected = candidate.digest();
        let (reply, receiver) = mpsc::channel();
        self.commands
            .try_send(Command::Apply {
                prior,
                candidate,
                expected,
                reply,
            })
            .map_err(|_| super::invalid("anti_dpi.owner", "owner command queue busy or closed"))?;
        Ok(receiver)
    }

    pub(crate) fn disconnect_bound(
        &self,
        prior: Binding,
    ) -> Result<DisconnectReceipt, ConfigError> {
        if !self.matches(prior) {
            return Err(super::invalid(
                "anti_dpi.owner",
                "stale instance or policy binding",
            ));
        }
        let (reply, receiver) = mpsc::channel();
        let (ack_send, ack) = tokio::sync::oneshot::channel();
        self.commands
            .try_send(Command::Disconnect { prior, reply, ack })
            .map_err(|_| super::invalid("anti_dpi.owner", "owner command queue busy or closed"))?;
        Ok((receiver, ack_send))
    }

    pub(crate) fn enter(&self) -> Connection<'_> {
        self.accepted.fetch_add(1, Ordering::Relaxed);
        self.active.fetch_add(1, Ordering::Relaxed);
        Connection(self)
    }
}

pub(crate) struct Connection<'a>(&'a Control);
impl Connection<'_> {
    pub(crate) fn failure(&self) {
        self.0.errors.fetch_add(1, Ordering::Relaxed);
    }
}
impl Drop for Connection<'_> {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn native_counter_snapshot_is_bound_and_expires() {
        let (control, _) = Control::channel().unwrap();
        control.set_phase(Phase::Connected);
        control.publication(1, [1; 32], true);
        let binding = control.status().binding;
        let counters = TunCounters {
            active: 2,
            created: 3,
            rejected: 4,
            received_packets: 1,
            received_bytes: 64,
            injected_packets: 2,
            injected_bytes: 120,
            strategy_prepared: [0; 6],
        };
        assert_eq!(control.tun_counters(binding), None);
        control.publish_tun_counters(counters);
        assert_eq!(control.tun_counters(binding), Some(counters));
        assert_eq!(TunCounters::parse(&counters.wire()), Some(counters));
        for malformed in [
            "2 1 4 0 0 0 0 0 0 0 0 0 0",
            "4097 4097 0 0 0 0 0 0 0 0 0 0 0",
            "01 2 3 0 0 0 0 0 0 0 0 0 0",
            "+1 2 3 0 0 0 0 0 0 0 0 0 0",
            "0 0 0 0 0 0 0 0 0 0 0 0 0 extra",
            "0 0",
            "0 0 0 0 1 0 0 0 0 0 0 0 0",
            "0 0 0 1 0 0 0 0 0 0 0 0 0",
            "0 0 0 0 0 2 1 0 0 0 0 0 0",
        ] {
            assert_eq!(TunCounters::parse(malformed), None);
        }
        let expired = std::time::Instant::now() - std::time::Duration::from_secs(3);
        *control.tun_snapshot.lock().unwrap() = Some((binding, counters, expired));
        assert_eq!(control.tun_counters(binding), None);
        control.publish_tun_counters(counters);
        control.publication(2, [2; 32], true);
        assert_eq!(control.tun_counters(binding), None);
        assert_eq!(control.tun_counters(control.status().binding), None);
        control.clear_tun_counters();
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn packet_ring_accounting_is_directional_and_saturates() {
        let mut sample = TunCounters::default();
        sample.receive_packet(64);
        sample.receive_packet(128);
        sample.inject_packet(80);
        assert_eq!((sample.received_packets, sample.received_bytes), (2, 192));
        assert_eq!((sample.injected_packets, sample.injected_bytes), (1, 80));
        sample.received_packets = u64::MAX;
        sample.received_bytes = u64::MAX;
        sample.receive_packet(64);
        assert_eq!(sample.received_packets, u64::MAX);
        assert_eq!(sample.received_bytes, u64::MAX);
        assert_eq!(TunCounters::parse(&sample.wire()), Some(sample));
    }

    #[test]
    fn prepared_strategy_counts_do_not_cross_owners() {
        use crate::{
            quic_core::wire::Version,
            routing::dpi::{Strategy, UdpStrategy},
        };
        let (first, _) = Control::channel().unwrap();
        let (second, _) = Control::channel().unwrap();
        first.note_tcp_prepared(Strategy::Header);
        first.note_tcp_prepared(Strategy::Middle);
        first.note_tcp_prepared(Strategy::Balanced);
        first.note_udp_prepared(UdpStrategy::Quic(Version::V1));
        first.note_udp_prepared(UdpStrategy::Quic(Version::V2));
        first.note_udp_prepared(UdpStrategy::StunBinding(
            crate::routing::dpi::udp::BindingStrategy::Fingerprint,
        ));
        second.note_tcp_prepared(Strategy::Balanced);
        assert_eq!(first.strategy_counts(), [1; 6]);
        assert_eq!(second.strategy_counts(), [0, 0, 1, 0, 0, 0]);
        first.strategy_prepared[0].store(u64::MAX, Ordering::Relaxed);
        first.note_tcp_prepared(Strategy::Header);
        assert_eq!(first.strategy_counts()[0], u64::MAX);
    }

    #[test]
    fn owner_state_and_counters_are_local() {
        let (first, _) = Control::channel().unwrap();
        let (second, _) = Control::channel().unwrap();
        assert!(!first.ready());
        first.set_phase(Phase::Connected);
        assert!(first.ready());
        first.publication(1, [1; 32], true);
        let stale = first.status().binding;
        assert!(first.matches(stale));
        assert!(!second.matches(stale));
        first.publication(2, [2; 32], true);
        assert!(!first.matches(stale));
        let connection = first.enter();
        connection.failure();
        assert_eq!(first.status().active, 1);
        assert_eq!(first.status().errors, 1);
        assert_eq!(second.status().accepted, 0);
        first.disconnect();
        assert!(!first.ready());
        drop(connection);
        assert_eq!(first.status().active, 0);
    }
}
