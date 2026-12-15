//! Bounded RFC 9002-style packet loss bookkeeping for one number space.
//! ACKs must come from an authenticated packet in that space. Returned
//! frame descriptors are candidates for retransmission, not a send queue:
//! the owner must suppress frames already acknowledged by another packet.
use super::{ack::Ack, wire::MAX_VARINT};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::{Duration, Instant},
};

const MAX_OUTSTANDING: usize = 4096;
const MAX_FRAMES: usize = 32;
const PACKET_THRESHOLD: u64 = 3;
const MAX_PACKET_THRESHOLD: u64 = 8;
const CLEAN_ACKS_PER_DECAY: u16 = 64;

/// The baseline loss thresholds are RFC 9002 floors, not tuned downward.
/// Extra time is bounded by one quarter of the current baseline and only learned from a
/// late ACK of an original packet (never from unauthenticated input).
#[derive(Default)]
struct Reordering {
    packet_extra: u64,
    time_extra: Duration,
    clean_acks: u16,
}

impl Reordering {
    fn threshold(&self) -> u64 {
        PACKET_THRESHOLD + self.packet_extra
    }

    fn delay(&self, base: Duration) -> Duration {
        base.saturating_add(self.time_extra.min(base / 4))
    }

    fn observe(
        &mut self,
        largest: u64,
        now: Instant,
        base: Duration,
        outcome: &Outcome,
        candidates: &BTreeSet<u64>,
        burned: &BTreeSet<u64>,
    ) {
        let mut learned = false;
        for packet in &outcome.late_acknowledged {
            if !packet.ack_eliciting || packet.frames.contains(&FrameRef::MtuProbe) {
                continue;
            }
            learned = true;
            let distance = if packet.number < largest {
                largest
                    - packet.number
                    - candidates.range(packet.number..largest).count() as u64
                    - burned.range(packet.number..largest).count() as u64
            } else {
                0
            };
            self.packet_extra = self.packet_extra.max(
                distance
                    .saturating_add(1)
                    .clamp(PACKET_THRESHOLD, MAX_PACKET_THRESHOLD)
                    - PACKET_THRESHOLD,
            );
            // Include one millisecond so equality at the detection timer
            // is not counted as protected by the observed envelope.
            let age = now.saturating_duration_since(packet.at);
            self.time_extra = self.time_extra.max(
                age.saturating_add(Duration::from_millis(1))
                    .saturating_sub(base)
                    .min(base / 4),
            );
        }
        if learned {
            self.clean_acks = 0;
        } else if outcome.newly_acked_eliciting && !outcome.acknowledged.is_empty() {
            self.clean_acks += 1;
            if self.clean_acks >= CLEAN_ACKS_PER_DECAY {
                self.packet_extra = self.packet_extra.saturating_sub(1);
                self.time_extra /= 2;
                self.clean_acks = 0;
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameRef {
    Crypto {
        offset: u64,
        len: u32,
    },
    Stream {
        id: u64,
        offset: u64,
        len: u32,
        fin: bool,
    },
    Control(u64),
    MtuProbe,
    PaddingOnly,
}

#[derive(Clone, Debug)]
pub struct Sent {
    pub number: u64,
    pub at: Instant,
    pub bytes: u32,
    pub ack_eliciting: bool,
    pub in_flight: bool,
    pub frames: Vec<FrameRef>,
}

#[derive(Default, Debug)]
pub struct Outcome {
    pub acknowledged: Vec<Sent>,
    pub lost: Vec<Sent>,
    /// Late ACKs carry delivery evidence, but no remaining flight credit.
    pub late_acknowledged: Vec<Sent>,
    pub acknowledged_bytes: u64,
    pub lost_bytes: u64,
    pub rtt_sample: Option<Duration>,
    pub newly_acked_eliciting: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Limit,
    Sequence,
    Ack,
    Clock,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Status {
    Pending,
    Acked,
    Lost,
    Neutral,
}

#[derive(Default)]
pub struct Ledger {
    next: u64,
    sent: VecDeque<Sent>,
    last_send: Option<Instant>,
    largest_ack: Option<u64>,
    bytes_in_flight: u64,
    congestion_history: BTreeMap<u64, (Instant, Status)>,
    ack_only: BTreeMap<u64, Instant>,
    recent_lost: BTreeMap<u64, Sent>,
    burned: BTreeSet<u64>,
    // Successfully sent validation-only PN on an unvalidated path.
    // Retain separately from unsent PN and active congestion history.
    candidate_sent: BTreeSet<u64>,
    reordering: Reordering,
}

impl Ledger {
    /// Retry resets recovery, but never the packet-number sequence.
    pub(crate) fn with_next(next: u64) -> Self {
        Self {
            next,
            ..Self::default()
        }
    }

    /// This stage requires contiguous attempted packet numbers. If sealing
    /// burns a number before transmission, the future owner must account for
    /// it explicitly instead of treating it as successfully sent.
    pub fn record(&mut self, packet: Sent) -> Result<(), Error> {
        if packet.number != self.next || packet.number > MAX_VARINT {
            return Err(Error::Sequence);
        }
        if packet.bytes == 0
            || packet.bytes > 65527
            || packet.frames.len() > MAX_FRAMES
            || (packet.in_flight && self.sent.len() == MAX_OUTSTANDING)
            || (!packet.in_flight && packet.ack_eliciting)
        {
            return Err(Error::Limit);
        }
        if self.last_send.is_some_and(|last| packet.at < last) {
            return Err(Error::Clock);
        }
        if packet.in_flight {
            self.bytes_in_flight = self
                .bytes_in_flight
                .checked_add(u64::from(packet.bytes))
                .ok_or(Error::Limit)?;
        }
        if packet.ack_eliciting {
            self.congestion_history
                .insert(packet.number, (packet.at, Status::Pending));
            if self.congestion_history.len() > MAX_OUTSTANDING * 2 {
                self.congestion_history.pop_first();
            }
        } else {
            self.ack_only.insert(packet.number, packet.at);
            if self.ack_only.len() > MAX_OUTSTANDING {
                self.ack_only.pop_first();
            }
        }
        self.next += 1;
        self.last_send = Some(packet.at);
        // ACK-only packets still consume packet numbers, but do not need
        // retention in the loss ledger.
        if packet.in_flight {
            self.sent.push_back(packet);
        }
        Ok(())
    }

    /// Abandon flight accounting for the old physical path, but never
    /// reset the connection-wide packet number or permit ACKs of unsent PN.
    pub(crate) fn restart_path(&mut self) {
        self.sent.clear();
        self.bytes_in_flight = 0;
        self.largest_ack = None;
        self.congestion_history.clear();
        self.ack_only.clear();
        self.recent_lost.clear();
        self.reordering = Reordering::default();
    }

    /// A definitive local EMSGSIZE means this number was never transmitted.
    /// Keep a bounded set for ACK validation; fail closed rather than forget.
    pub(crate) fn burn(&mut self, number: u64, now: Instant) -> Result<(), Error> {
        if number != self.next || number > MAX_VARINT {
            return Err(Error::Sequence);
        }
        if self.burned.len() >= MAX_OUTSTANDING {
            return Err(Error::Limit);
        }
        if self.last_send.is_some_and(|last| now < last) {
            return Err(Error::Clock);
        }
        self.burned.insert(number);
        self.next += 1;
        self.last_send = Some(now);
        Ok(())
    }

    /// Candidate validation shares the wire PN space but not recovery
    /// credit. Its independent path budget is enforced by the caller.
    /// Never forget a retained number while an active ACK may cover it.
    pub(crate) fn can_record_candidate(&self) -> bool {
        self.candidate_sent.len() < MAX_OUTSTANDING && self.next <= MAX_VARINT
    }

    pub(crate) fn record_candidate(&mut self, number: u64, now: Instant) -> Result<(), Error> {
        if number != self.next || number > MAX_VARINT {
            return Err(Error::Sequence);
        }
        if !self.can_record_candidate() {
            return Err(Error::Limit);
        }
        if self.last_send.is_some_and(|last| now < last) {
            return Err(Error::Clock);
        }
        self.candidate_sent.insert(number);
        self.next += 1;
        self.last_send = Some(now);
        Ok(())
    }

    /// Ignore candidate-only ACK ranges for the active loss frontier.
    /// The full original ACK still undergoes unsent/range validation.
    pub(crate) fn largest_recovery_ack(&self, ack: &Ack) -> Option<u64> {
        for range in &ack.ranges {
            let mut last = range.last;
            while last >= range.first {
                if !self.candidate_sent.contains(&last) {
                    return Some(last);
                }
                let Some(previous) = last.checked_sub(1) else {
                    break;
                };
                last = previous;
            }
        }
        None
    }

    pub(crate) fn has_eliciting_flight(&self) -> bool {
        self.sent.iter().any(|packet| packet.ack_eliciting)
    }

    /// First packet number not yet committed or burned on this connection.
    /// Path-local evidence can use it without resetting the wire space.
    pub(crate) fn next_packet_number(&self) -> u64 {
        self.next
    }

    pub fn bytes_in_flight(&self) -> u64 {
        self.bytes_in_flight
    }

    /// Send timestamp for ECN congestion feedback (RFC 9002 Appendix B.7).
    /// Read before ACK processing retires ACK-only timestamps. The caller
    /// must validate the entire ACK before using this evidence.
    pub(crate) fn sent_at(&self, number: u64) -> Option<Instant> {
        self.congestion_history
            .get(&number)
            .map(|(at, _)| *at)
            .or_else(|| self.ack_only.get(&number).copied())
            .or_else(|| {
                self.sent
                    .iter()
                    .find(|packet| packet.number == number)
                    .map(|packet| packet.at)
            })
            .or_else(|| self.recent_lost.get(&number).map(|packet| packet.at))
    }

    /// Apply an ACK atomically after validating its descending, disjoint
    /// ranges and that it cannot acknowledge unsent packet numbers.
    pub fn acknowledge(
        &mut self,
        ack: &Ack,
        now: Instant,
        loss_delay: Duration,
    ) -> Result<Outcome, Error> {
        self.acknowledge_with_delay(ack, now, |_| loss_delay)
    }

    /// Validate ACK ranges against the shared wire PN without changing
    /// active RTT, loss, aliases or PTO. Path proofs may inspect only
    /// already-sent numbers before committing their recovery state.
    pub(crate) fn validate_ack(&self, ack: &Ack, now: Instant) -> Result<(), Error> {
        let first = ack.ranges.first().ok_or(Error::Ack)?;
        if ack.ranges.len() > super::ack::MAX_ACK_RANGES as usize + 1 || first.last >= self.next {
            return Err(Error::Ack);
        }
        let mut previous: Option<u64> = None;
        for r in &ack.ranges {
            if r.first > r.last
                || r.last >= self.next
                || self.burned.range(r.first..=r.last).next().is_some()
                || previous.is_some_and(|low| low.checked_sub(2).is_none_or(|bound| r.last > bound))
            {
                return Err(Error::Ack);
            }
            previous = Some(r.first);
        }
        if self.last_send.is_some_and(|at| now < at) {
            return Err(Error::Clock);
        }
        Ok(())
    }

    /// The RFC 9002 ACK handler updates RTT before time-threshold loss detection.
    pub(crate) fn acknowledge_with_delay(
        &mut self,
        ack: &Ack,
        now: Instant,
        delay: impl FnOnce(Option<Duration>) -> Duration,
    ) -> Result<Outcome, Error> {
        self.validate_ack(ack, now)?;
        let first = ack.ranges.first().ok_or(Error::Ack)?;
        let Some(largest) = self.largest_recovery_ack(ack) else {
            return Ok(Outcome::default());
        };
        self.largest_ack = Some(self.largest_ack.map_or(largest, |old| old.max(largest)));
        // RFC 9002 section 5.1: sample the largest newly acknowledged
        // packet, provided at least one newly ACKed packet is eliciting.
        // The largest itself can be ACK-only. Old-path timestamps were
        // cleared on migration, and an ACK can never sample twice.
        let largest_at = self
            .congestion_history
            .get(&largest)
            .filter(|(_, status)| *status != Status::Acked)
            .map(|(at, _)| *at)
            .or_else(|| self.ack_only.get(&largest).copied());
        let mut result = Outcome::default();
        for range in &ack.ranges {
            for (_, (_, status)) in self.congestion_history.range_mut(range.first..=range.last) {
                result.newly_acked_eliciting |= *status != Status::Acked;
                *status = Status::Acked;
            }
        }
        self.ack_only.retain(|number, _| !ack.acknowledges(*number));
        self.recent_lost.retain(|number, packet| {
            if ack.acknowledges(*number) {
                result.late_acknowledged.push(packet.clone());
                false
            } else {
                true
            }
        });
        let mut pending = VecDeque::with_capacity(self.sent.len());
        while let Some(p) = self.sent.pop_front() {
            if ack.acknowledges(p.number) {
                result.newly_acked_eliciting |= p.ack_eliciting;
                if p.in_flight {
                    let bytes = u64::from(p.bytes);
                    self.bytes_in_flight -= bytes;
                    result.acknowledged_bytes += bytes;
                }
                result.acknowledged.push(p);
            } else {
                pending.push_back(p);
            }
        }
        self.sent = pending;
        // If the wire-largest PN belongs to a candidate, the ACK
        // delay describes that packet, not an earlier active-path send.
        if result.newly_acked_eliciting && first.last == largest {
            result.rtt_sample = largest_at.map(|at| now.duration_since(at));
        }
        let loss_delay = delay(result.rtt_sample);
        self.reordering.observe(
            self.largest_ack.expect("validated ACK"),
            now,
            loss_delay,
            &result,
            &self.candidate_sent,
            &self.burned,
        );
        self.detect(now, loss_delay, &mut result);
        Ok(result)
    }

    pub fn on_loss_timer(&mut self, now: Instant, loss_delay: Duration) -> Result<Outcome, Error> {
        if self.last_send.is_some_and(|at| now < at) {
            return Err(Error::Clock);
        }
        let mut result = Outcome::default();
        self.detect(now, loss_delay, &mut result);
        Ok(result)
    }

    fn detect(&mut self, now: Instant, delay: Duration, out: &mut Outcome) {
        let Some(largest) = self.largest_ack else {
            return;
        };
        let threshold = self.reordering.threshold();
        let delay = self.reordering.delay(delay);
        let mut pending = VecDeque::with_capacity(self.sent.len());
        // Validation-only and definitively unsent numbers never
        // represent active transmissions. Both histories are disjoint and
        // ordered; sweep each once instead of rescanning per packet.
        let mut candidates = self.candidate_sent.range(..largest).peekable();
        let mut burned = self.burned.range(..largest).peekable();
        let mut skipped = (self.candidate_sent.range(..largest).count()
            + self.burned.range(..largest).count()) as u64;
        while let Some(p) = self.sent.pop_front() {
            while candidates.peek().is_some_and(|number| **number < p.number) {
                candidates.next();
                skipped -= 1;
            }
            while burned.peek().is_some_and(|number| **number < p.number) {
                burned.next();
                skipped -= 1;
            }
            let lost = p.number < largest
                && (largest - p.number - skipped >= threshold || now.duration_since(p.at) >= delay);
            if lost {
                if p.in_flight {
                    let bytes = u64::from(p.bytes);
                    self.bytes_in_flight -= bytes;
                    out.lost_bytes += bytes;
                }
                if let Some((_, status)) = self.congestion_history.get_mut(&p.number) {
                    *status = if p.frames.contains(&FrameRef::MtuProbe) {
                        Status::Neutral
                    } else {
                        Status::Lost
                    };
                }
                self.recent_lost.insert(p.number, p.clone());
                if self.recent_lost.len() > MAX_OUTSTANDING {
                    self.recent_lost.pop_first();
                }
                out.lost.push(p);
            } else {
                pending.push_back(p);
            }
        }
        self.sent = pending;
    }

    /// RFC 9002 persistent congestion can span multiple ACK/loss events.
    /// An unresolved or ACKed ack-eliciting packet breaks the run; ignored
    /// ACK-only numbers do not. Bounded history eviction is conservative.
    #[cfg(test)]
    pub(crate) fn persistent_end(
        &self,
        first_rtt: Instant,
        threshold: Duration,
    ) -> Option<Instant> {
        let mut start = None;
        let mut end = None;
        for &(at, status) in self.congestion_history.values() {
            if status != Status::Lost || at < first_rtt {
                start = None;
                continue;
            }
            let begin = *start.get_or_insert(at);
            if at.saturating_duration_since(begin) >= threshold {
                end = Some(at);
            }
        }
        end
    }

    /// Earliest time-threshold deadline; PTO for the no-ACK case belongs to
    /// connection-level recovery and is intentionally not synthesized here.
    pub fn loss_deadline(&self, delay: Duration) -> Option<Instant> {
        let largest = self.largest_ack?;
        let delay = self.reordering.delay(delay);
        self.sent
            .iter()
            .filter(|p| p.number < largest)
            .filter_map(|p| p.at.checked_add(delay))
            .min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic_core::ack::Range;

    fn packet(number: u64, at: Instant) -> Sent {
        Sent {
            number,
            at,
            bytes: 1200,
            ack_eliciting: true,
            in_flight: true,
            frames: vec![FrameRef::Crypto {
                offset: number,
                len: 1,
            }],
        }
    }
    fn ack(number: u64) -> Ack {
        Ack {
            delay: 0,
            ranges: vec![Range {
                first: number,
                last: number,
            }],
            ecn: None,
        }
    }

    #[test]
    fn packet_and_time_loss_with_retransmission_candidates() {
        let now = Instant::now();
        let mut l = Ledger::default();
        for n in 0..4 {
            l.record(packet(n, now)).unwrap();
        }
        let result = l
            .acknowledge(&ack(3), now, Duration::from_millis(20))
            .unwrap();
        assert_eq!(result.acknowledged_bytes, 1200);
        assert_eq!(result.lost_bytes, 1200);
        assert_eq!(result.lost[0].number, 0);
        assert_eq!(
            result.lost[0].frames,
            [FrameRef::Crypto { offset: 0, len: 1 }]
        );
        assert_eq!(l.bytes_in_flight(), 2400);
        assert_eq!(
            l.loss_deadline(Duration::from_millis(20)),
            Some(now + Duration::from_millis(20))
        );
        let out = l
            .on_loss_timer(now + Duration::from_millis(20), Duration::from_millis(20))
            .unwrap();
        assert_eq!(out.lost_bytes, 2400);
        assert_eq!(l.bytes_in_flight(), 0);
        assert!(l
            .acknowledge(&ack(3), now, Duration::ZERO)
            .unwrap()
            .acknowledged
            .is_empty());
    }

    #[test]
    fn persistent_congestion_spans_events_but_late_ack_breaks_interval() {
        let now = Instant::now();
        let tick = Duration::from_millis(10);
        let mut l = Ledger::default();
        l.record(packet(0, now)).unwrap();
        let mut ack_only = packet(1, now + tick);
        ack_only.ack_eliciting = false;
        ack_only.in_flight = false;
        l.record(ack_only).unwrap();
        l.record(packet(2, now + tick * 2)).unwrap();
        l.record(packet(3, now + tick * 3)).unwrap();
        l.record(packet(4, now + tick * 4)).unwrap();
        let at = now + tick * 4;
        // Packet 0 is lost by packet threshold; 2 and 3 remain pending.
        l.acknowledge(&ack(4), at, tick * 4).unwrap();
        assert_eq!(l.persistent_end(now, tick * 2), None);
        l.on_loss_timer(at + tick * 4, tick * 4).unwrap();
        assert_eq!(l.persistent_end(now, tick * 2), Some(now + tick * 3));
        // A late ACK splits the run, including across an ACK-only number.
        l.acknowledge(&ack(2), at + tick * 4, tick * 4).unwrap();
        assert_eq!(l.persistent_end(now, tick * 2), None);
        l.restart_path();
        assert_eq!(l.persistent_end(now, tick), None);
    }

    #[test]
    fn updated_rtt_controls_time_threshold_in_same_ack() {
        let now = Instant::now();
        let mut l = Ledger::default();
        l.record(packet(0, now)).unwrap();
        l.record(packet(1, now + Duration::from_millis(20)))
            .unwrap();
        let out = l
            .acknowledge_with_delay(&ack(1), now + Duration::from_millis(30), |sample| {
                assert_eq!(sample, Some(Duration::from_millis(10)));
                Duration::from_millis(12)
            })
            .unwrap();
        assert_eq!(out.lost.len(), 1);
    }

    #[test]
    fn candidate_history_exhaustion_preserves_active_number_space() {
        let now = Instant::now();
        let mut ledger = Ledger::default();
        for number in 0..MAX_OUTSTANDING as u64 {
            assert!(ledger.can_record_candidate());
            ledger.record_candidate(number, now).unwrap();
        }
        let next = MAX_OUTSTANDING as u64;
        assert!(!ledger.can_record_candidate());
        assert_eq!(ledger.record_candidate(next, now), Err(Error::Limit));
        ledger.record(packet(next, now)).unwrap();
        let old = ledger
            .acknowledge(&ack(next - 1), now, Duration::ZERO)
            .unwrap();
        assert_eq!(old.acknowledged_bytes, 0);
        assert_eq!(ledger.bytes_in_flight(), 1200);
        let active = ledger.acknowledge(&ack(next), now, Duration::ZERO).unwrap();
        assert_eq!(active.acknowledged_bytes, 1200);
        assert_eq!(ledger.bytes_in_flight(), 0);
    }

    #[test]
    fn candidate_numbers_do_not_advance_loss_frontier_or_inflate_packet_gap() {
        let now = Instant::now();
        let mut ledger = Ledger::default();
        let delay = Duration::from_secs(1);
        ledger.record(packet(0, now)).unwrap();
        for number in 1..=4 {
            ledger.record_candidate(number, now).unwrap();
        }
        let candidate_ack = Ack {
            delay: 0,
            ranges: vec![Range { first: 1, last: 4 }],
            ecn: None,
        };
        let outcome = ledger.acknowledge(&candidate_ack, now, delay).unwrap();
        assert_eq!(outcome.lost_bytes, 0);
        assert_eq!(outcome.rtt_sample, None);
        assert!(!outcome.newly_acked_eliciting);
        assert_eq!(ledger.largest_ack, None);
        assert_eq!(ledger.loss_deadline(delay), None);
        ledger.record(packet(5, now)).unwrap();
        ledger.record_candidate(6, now).unwrap();
        let mixed = Ack {
            delay: 0,
            ranges: vec![Range { first: 5, last: 6 }],
            ecn: None,
        };
        let outcome = ledger.acknowledge(&mixed, now, delay).unwrap();
        assert_eq!(outcome.acknowledged_bytes, 1200);
        assert_eq!(outcome.rtt_sample, None);
        assert_eq!(outcome.lost_bytes, 0);
        assert_eq!(ledger.largest_ack, Some(5));
        assert_eq!(ledger.bytes_in_flight(), 1200);
        ledger.restart_path();
        assert!(ledger.acknowledge(&ack(6), now, delay).is_ok());
        assert_eq!(ledger.largest_ack, None);
        ledger.burn(7, now).unwrap();
        assert_eq!(
            ledger.acknowledge(&ack(7), now, delay).unwrap_err(),
            Error::Ack
        );
    }

    #[test]
    fn unsent_and_candidate_gaps_do_not_inflate_loss_or_reordering_threshold() {
        let now = Instant::now();
        let delay = Duration::from_secs(1);
        let mut ledger = Ledger::default();
        ledger.record(packet(0, now)).unwrap();
        ledger.burn(1, now).unwrap();
        ledger.record_candidate(2, now).unwrap();
        ledger.burn(3, now).unwrap();
        // One and two genuine active transmissions beyond packet zero
        // must not declare it lost, despite the larger wire PN gap.
        for n in [4, 5] {
            ledger.record(packet(n, now)).unwrap();
            let outcome = ledger.acknowledge(&ack(n), now, delay).unwrap();
            assert!(outcome.lost.is_empty());
            assert_eq!(ledger.bytes_in_flight(), 1200);
        }
        ledger.record(packet(6, now)).unwrap();
        let outcome = ledger.acknowledge(&ack(6), now, delay).unwrap();
        assert_eq!(outcome.lost.len(), 1);
        assert_eq!(outcome.lost[0].number, 0);
        assert_eq!(ledger.bytes_in_flight(), 0);
        let late = ledger.acknowledge(&ack(0), now, delay).unwrap();
        assert_eq!(late.late_acknowledged.len(), 1);
        assert_eq!(ledger.reordering.threshold(), 4);
        for n in [1, 3] {
            assert_eq!(
                ledger.acknowledge(&ack(n), now, delay).unwrap_err(),
                Error::Ack
            );
        }
    }

    #[test]
    fn burned_packet_numbers_never_become_acknowledgeable_after_migration() {
        let now = Instant::now();
        let mut l = Ledger::default();
        l.record(packet(0, now)).unwrap();
        l.burn(1, now).unwrap();
        l.record(packet(2, now)).unwrap();
        let a = Ack {
            delay: 0,
            ranges: vec![Range { first: 0, last: 2 }],
            ecn: None,
        };
        assert_eq!(
            l.acknowledge(&a, now, Duration::ZERO).unwrap_err(),
            Error::Ack
        );
        assert_eq!(l.bytes_in_flight(), 2400);
        l.restart_path();
        assert_eq!(
            l.acknowledge(&ack(1), now, Duration::ZERO).unwrap_err(),
            Error::Ack
        );
        l.record(packet(3, now)).unwrap();
    }

    #[test]
    fn sample_largest_ack_only_when_new_eliciting_packet_is_acknowledged() {
        let start = Instant::now();
        let delta = Duration::from_millis(10);
        let mut l = Ledger::default();
        l.record(packet(0, start)).unwrap();
        let mut pure = packet(1, start + delta);
        pure.ack_eliciting = false;
        pure.in_flight = false;
        l.record(pure).unwrap();
        let both = Ack {
            delay: 0,
            ranges: vec![Range { first: 0, last: 1 }],
            ecn: None,
        };
        let outcome = l.acknowledge(&both, start + delta * 3, delta * 4).unwrap();
        assert_eq!(outcome.rtt_sample, Some(delta * 2));
        assert!(outcome.newly_acked_eliciting);
        assert_eq!(outcome.acknowledged_bytes, 1200);
        let duplicate = l.acknowledge(&both, start + delta * 4, delta).unwrap();
        assert!(!duplicate.newly_acked_eliciting);
        assert_eq!(duplicate.rtt_sample, None);
        let mut pure = packet(2, start + delta * 4);
        pure.ack_eliciting = false;
        pure.in_flight = false;
        l.record(pure).unwrap();
        assert_eq!(
            l.acknowledge(&ack(2), start + delta * 5, delta)
                .unwrap()
                .rtt_sample,
            None
        );
    }

    #[test]
    fn late_ack_preserves_delivery_metadata_without_releasing_flight_twice() {
        let start = Instant::now();
        let delta = Duration::from_millis(10);
        let mut l = Ledger::default();
        for n in 0..4 {
            l.record(packet(n, start)).unwrap();
        }
        let first = l.acknowledge(&ack(3), start + delta, delta * 2).unwrap();
        assert_eq!(first.lost[0].number, 0);
        let flight = l.bytes_in_flight();
        let late = l.acknowledge(&ack(0), start + delta, delta * 2).unwrap();
        assert_eq!(late.late_acknowledged.len(), 1);
        assert_eq!(late.late_acknowledged[0].bytes, 1200);
        assert_eq!(late.acknowledged_bytes, 0);
        assert_eq!(l.bytes_in_flight(), flight);
        assert!(l
            .acknowledge(&ack(0), start + delta, delta * 2)
            .unwrap()
            .late_acknowledged
            .is_empty());
    }

    #[test]
    fn adaptive_reordering_uses_late_original_ack_and_bounded_decay() {
        let start = Instant::now();
        let base = Duration::from_millis(100);
        let mut l = Ledger::default();
        for n in 0..4 {
            l.record(packet(n, start)).unwrap();
        }
        let first = l.acknowledge(&ack(3), start + base / 2, base).unwrap();
        assert_eq!(first.lost[0].number, 0);
        let late = l
            .acknowledge(&ack(0), start + base + Duration::from_millis(20), base)
            .unwrap();
        assert_eq!(late.late_acknowledged.len(), 1);
        assert_eq!(l.reordering.threshold(), 4);
        assert_eq!(l.reordering.delay(base), base + Duration::from_millis(21));
        // Repeated identical ACK is not evidence and cannot increase the window.
        l.acknowledge(&ack(0), start + base * 2, base).unwrap();
        assert_eq!(l.reordering.delay(base), base + Duration::from_millis(21));
        l.restart_path();
        assert_eq!(l.reordering.threshold(), PACKET_THRESHOLD);
        assert_eq!(l.reordering.delay(base), base);
        // Observe an extreme sample: both dimensions have fixed caps.
        let mut model = Reordering::default();
        let sample = Outcome {
            late_acknowledged: vec![packet(0, start)],
            ..Outcome::default()
        };
        model.observe(
            100,
            start + base * 20,
            base,
            &sample,
            &BTreeSet::new(),
            &BTreeSet::new(),
        );
        assert_eq!(model.threshold(), MAX_PACKET_THRESHOLD);
        assert_eq!(model.delay(base), base + base / 4);
        let clean = Outcome {
            acknowledged: vec![packet(1, start)],
            newly_acked_eliciting: true,
            ..Outcome::default()
        };
        for _ in 0..CLEAN_ACKS_PER_DECAY {
            model.observe(
                100,
                start + base * 20,
                base,
                &clean,
                &BTreeSet::new(),
                &BTreeSet::new(),
            );
        }
        assert_eq!(model.threshold(), MAX_PACKET_THRESHOLD - 1);
        assert_eq!(model.delay(base), base + base / 8);
    }

    #[test]
    fn invalid_ack_and_sequences_do_not_mutate() {
        let now = Instant::now();
        let mut l = Ledger::default();
        assert_eq!(l.record(packet(1, now)), Err(Error::Sequence));
        l.record(packet(0, now)).unwrap();
        assert_eq!(
            l.acknowledge(&ack(1), now, Duration::ZERO).unwrap_err(),
            Error::Ack
        );
        let bad = Ack {
            delay: 0,
            ranges: vec![Range { first: 1, last: 0 }],
            ecn: None,
        };
        assert_eq!(
            l.acknowledge(&bad, now, Duration::ZERO).unwrap_err(),
            Error::Ack
        );
        assert_eq!(l.bytes_in_flight(), 1200);
        assert!(l
            .on_loss_timer(now, Duration::ZERO)
            .unwrap()
            .lost
            .is_empty());
        assert_eq!(
            l.acknowledge(&ack(0), now, Duration::ZERO)
                .unwrap()
                .rtt_sample,
            Some(Duration::ZERO)
        );
        assert_eq!(l.bytes_in_flight(), 0);
    }
}
