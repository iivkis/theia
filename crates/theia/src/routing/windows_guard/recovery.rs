//! Elevated offline recovery of an interrupted machine transaction.
//! No configuration file, internet, driver download or UI dependency.
//! Retain the Guard until both the exact interface and PnP device vanish.
use super::{
    denied,
    journal::{encode, CaptureIdentity, MachineJournal, Phase, Record},
    observe, release, Observation,
};
use crate::diagnostics::io_stage;
use crate::routing::wintun::{
    capture::OwnedCapture,
    device::{self, DeviceKind},
};
use sha2::{Digest, Sha256};
use std::{
    io,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Review {
    Ready {
        guard: Observation,
        phase: Phase,
    },
    CapturePresent {
        capture: Option<CaptureIdentity>,
        kind: DeviceKind,
    },
    Conflict,
}
fn classify(
    guard: Observation,
    capture: Option<CaptureIdentity>,
    kind: Option<DeviceKind>,
    phase: Phase,
) -> Review {
    if guard == Observation::Conflict || (capture.is_some() && kind != Some(DeviceKind::Installed))
    {
        Review::Conflict
    } else if let Some(kind) = kind {
        if guard == Observation::Exact && phase == Phase::Pending {
            Review::CapturePresent { capture, kind }
        } else {
            // Never mutate capture with absent/untrusted protection or
            // after the durable release marker has been written.
            Review::Conflict
        }
    } else {
        Review::Ready { guard, phase }
    }
}

fn snapshot(record: &Record) -> io::Result<Review> {
    let guard = io_stage("tun_recovery", "snapshot_guard", || observe(record.guard()))?;
    let capture = io_stage("tun_recovery", "snapshot_interface", || {
        record.live_capture()
    })?;
    let guid = record.adapter_guid();
    let present = io_stage("tun_recovery", "snapshot_device", || device::present(&guid))?;
    if present && (guard != Observation::Exact || record.phase() != Phase::Pending) {
        return Ok(Review::Conflict);
    }
    let allow_stub = capture.is_none() && record.may_recover_stub();
    let kind = if present {
        Some(io_stage(
            "tun_recovery",
            "snapshot_device_identity",
            || device::verify_recovery(&guid, allow_stub),
        )?)
    } else {
        None
    };
    let review = classify(guard, capture, kind, record.phase());
    io_stage("tun_recovery", "snapshot_recheck", || {
        if observe(record.guard())? != guard
            || record.live_capture()? != capture
            || device::present(&guid)? != present
            || kind.is_some_and(|expected| {
                device::verify_recovery(&guid, allow_stub).ok() != Some(expected)
            })
        {
            return Err(denied());
        }
        Ok(())
    })?;
    crate::diag!(
        Info,
        "tun_recovery",
        "snapshot_classified",
        "guard" = crate::diagnostics::Value::Label(match guard {
            Observation::Absent => "absent",
            Observation::Exact => "exact",
            Observation::Conflict => "conflict",
        }),
        "capture" = crate::diagnostics::Value::Flag(capture.is_some()),
        "device" = crate::diagnostics::Value::Label(match kind {
            None => "absent",
            Some(DeviceKind::Installed) => "installed",
            Some(DeviceKind::Stub) => "stub",
        }),
        "phase" = crate::diagnostics::Value::Label(match record.phase() {
            Phase::Pending => "pending",
            Phase::ReleaseAuthorized => "release_authorized",
        })
    );
    Ok(review)
}

fn confirmation(record: &Record, review: Review) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(b"theia/anti-dpi/machine-recovery/cleanup-and-release/v1\0");
    hash.update(encode(record)?);
    match review {
        Review::Ready { guard, phase } => {
            hash.update([
                0,
                match guard {
                    Observation::Absent => 0,
                    Observation::Exact => 1,
                    Observation::Conflict => return Err(denied()),
                },
                match phase {
                    Phase::Pending => 0,
                    Phase::ReleaseAuthorized => 1,
                },
            ]);
        }
        Review::CapturePresent { capture, kind } => {
            hash.update([
                1,
                u8::from(capture.is_some()),
                match kind {
                    DeviceKind::Installed => 1,
                    DeviceKind::Stub => 2,
                },
            ]);
            if let Some(identity) = capture {
                hash.update(identity.luid.to_be_bytes());
                hash.update(identity.index.to_be_bytes());
            }
        }
        Review::Conflict => return Err(denied()),
    }
    Ok(hash.finalize().into())
}

// Never interpret a changed observation as consent to a different release.
fn require_confirmation(supplied: [u8; 32], observed: [u8; 32]) -> io::Result<()> {
    if supplied != observed {
        return Err(denied());
    }
    Ok(())
}

fn hex(bytes: [u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

pub(super) fn cleanup_capture(
    journal: &MachineJournal,
    record: &Record,
    capture: Option<CaptureIdentity>,
    kind: DeviceKind,
    permit: impl Fn() -> bool,
) -> io::Result<()> {
    let guard = || {
        permit()
            && matches!(journal.read(), Ok(Some(ref current)) if current == record)
            && matches!(observe(record.guard()), Ok(Observation::Exact))
            && permit()
    };
    let guid = record.adapter_guid();
    io_stage("tun_recovery", "cleanup_recheck_guard_interface", || {
        if !guard() || record.live_capture()? != capture {
            return Err(denied());
        }
        Ok(())
    })?;
    let allow_stub = capture.is_none() && record.may_recover_stub();
    io_stage("tun_recovery", "cleanup_verify_device", || {
        if device::verify_recovery(&guid, allow_stub)? != kind {
            return Err(denied());
        }
        Ok(())
    })?;
    if let Some(identity) = capture {
        let owned = io_stage("tun_recovery", "cleanup_reconstruct_capture", || {
            OwnedCapture::for_recovery(guid, identity.luid, identity.index)
        })?;
        io_stage("tun_recovery", "cleanup_network_rows", || {
            owned.cleanup(guard)
        })?;
    }
    if !guard() {
        return Err(denied());
    }
    // A vanished interface is safe only when the exact PnP device has
    // also vanished. If it remains, remove that device (not its driver).
    if device::present(&guid)? {
        let current = record.live_capture()?;
        if current.is_some() && current != capture {
            return Err(denied());
        }
        io_stage("tun_recovery", "cleanup_remove_device", || {
            device::remove_owned(&guid, kind, || {
                if !guard() {
                    return false;
                }
                match record.live_capture() {
                    Ok(None) => true,
                    Ok(Some(identity))
                        if Some(identity) == capture && kind == DeviceKind::Installed =>
                    {
                        OwnedCapture::for_recovery(guid, identity.luid, identity.index)
                            .and_then(|owned| owned.verify_cleaned())
                            .is_ok()
                    }
                    _ => false,
                }
            })
        })?;
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if !guard() {
            return Err(denied());
        }
        if record.capture_absent()? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

// Shared production sequencing; the fault-injection backend below cannot
// grant native capabilities. Every operation must be verified by its owner.
trait RecoverySteps {
    fn verify(&mut self, review: Review) -> io::Result<()>;
    fn cleanup(&mut self, capture: Option<CaptureIdentity>, kind: DeviceKind) -> io::Result<()>;
    fn confirm_absent(&mut self) -> io::Result<()>;
    fn authorize(&mut self) -> io::Result<()>;
    fn release(&mut self) -> io::Result<()>;
    fn finish(&mut self) -> io::Result<()>;
}

fn execute(steps: &mut impl RecoverySteps, review: Review) -> io::Result<()> {
    if review == Review::Conflict {
        return Err(denied());
    }
    io_stage("tun_recovery", "verify_snapshot", || steps.verify(review))?;
    if let Review::CapturePresent { capture, kind } = review {
        io_stage("tun_recovery", "cleanup_capture", || {
            steps.cleanup(capture, kind)
        })?;
    }
    finalize_release(steps, "tun_recovery")
}

// One finalization order for normal Disconnect and offline recovery.
// The live owner supplies its additional cancellation/continuity fence;
// an offline caller has instead acquired the exclusive machine lease and
// matched the explicitly reviewed digest before reaching this sequence.
fn finalize_release(steps: &mut impl RecoverySteps, component: &'static str) -> io::Result<()> {
    io_stage(component, "confirm_capture_absent", || {
        steps.confirm_absent()
    })?;
    io_stage(component, "authorize_release", || steps.authorize())?;
    io_stage(component, "confirm_capture_absent", || {
        steps.confirm_absent()
    })?;
    io_stage(component, "release_wfp", || steps.release())?;
    io_stage(component, "finish_journal", || steps.finish())
}

struct NativeRecovery<'a> {
    journal: &'a MachineJournal,
    record: Record,
    live_permit: Option<&'a dyn Fn() -> bool>,
}

impl NativeRecovery<'_> {
    fn check_live_permit(&self) -> io::Result<()> {
        if self.live_permit.is_some_and(|permit| !permit()) {
            return Err(denied());
        }
        Ok(())
    }
}

/// The live owner has already revoked carriers, drained its actor and
/// removed the capture. Never accept a previously authorized record here.
pub(super) fn finalize_disconnect(
    journal: &MachineJournal,
    record: &Record,
    permit: &dyn Fn() -> bool,
) -> io::Result<()> {
    if record.phase() != Phase::Pending {
        return Err(denied());
    }
    finalize_release(
        &mut NativeRecovery {
            journal,
            record: record.clone(),
            live_permit: Some(permit),
        },
        "tun_owner",
    )
}

impl RecoverySteps for NativeRecovery<'_> {
    fn verify(&mut self, review: Review) -> io::Result<()> {
        if self.journal.read()?.as_ref() != Some(&self.record) || snapshot(&self.record)? != review
        {
            return Err(denied());
        }
        Ok(())
    }

    fn cleanup(&mut self, capture: Option<CaptureIdentity>, kind: DeviceKind) -> io::Result<()> {
        cleanup_capture(self.journal, &self.record, capture, kind, || {
            self.check_live_permit().is_ok()
        })
    }

    fn confirm_absent(&mut self) -> io::Result<()> {
        if !self.record.capture_absent()? || self.journal.read()?.as_ref() != Some(&self.record) {
            return Err(denied());
        }
        self.check_live_permit()
    }

    fn authorize(&mut self) -> io::Result<()> {
        self.check_live_permit()?;
        if self.record.phase() == Phase::Pending {
            self.record = self.journal.authorize_release(&self.record)?;
        }
        Ok(())
    }

    fn release(&mut self) -> io::Result<()> {
        if self.record.phase() != Phase::ReleaseAuthorized {
            return Err(denied());
        }
        self.check_live_permit()?;
        release(self.record.guard())
    }

    fn finish(&mut self) -> io::Result<()> {
        self.journal.finish(&self.record)
    }
}

/// Preview binds exact protected intent and observed state. Explicit
/// confirmation authorizes cleanup of that journal-owned capture and
/// release only after positive absence. Unknown objects are never reset.
pub fn review_or_release(confirm: Option<[u8; 32]>) -> io::Result<String> {
    let _mode = io_stage(
        "tun_recovery",
        "acquire_mode",
        crate::windows_mode::ModeLease::machine,
    )?;
    let Some(journal) = io_stage(
        "tun_recovery",
        "acquire_journal",
        MachineJournal::acquire_existing,
    )?
    else {
        return if confirm.is_none() {
            Ok("No recorded TUN owner transaction. WFP was not changed.".to_owned())
        } else {
            Err(denied())
        };
    };
    let Some(record) = io_stage("tun_recovery", "read_journal", || journal.read())? else {
        return if confirm.is_none() {
            Ok("No recorded TUN owner transaction. WFP was not changed.".to_owned())
        } else {
            Err(denied())
        };
    };
    let review = io_stage("tun_recovery", "snapshot", || snapshot(&record))?;
    let digest = io_stage("tun_recovery", "confirmation_digest", || {
        confirmation(&record, review)
    })?;
    let Some(confirm) = confirm else {
        let message = match review {
            Review::Ready { .. } => "Recorded interface and PnP device absent. Explicit release removes only exact owned WFP objects.",
            Review::CapturePresent { kind: DeviceKind::Stub, .. } => "Recorded incomplete Wintun creation stub present. Explicit recovery removes only the positively identified stub under the Guard.",
            Review::CapturePresent { kind: DeviceKind::Installed, .. } => "Recorded Wintun device present. Explicit recovery cleans only exact owned capture settings and device under the Guard before releasing protection.",
            Review::Conflict => return Err(denied()),
        };
        return Ok(format!("{message} Subsequent network traffic is not protected by Theia.\nRun: theia anti-dpi tun-recover --confirm {}", hex(digest)));
    };
    io_stage("tun_recovery", "confirmation_match", || {
        require_confirmation(confirm, digest)
    })?;
    execute(
        &mut NativeRecovery {
            journal: &journal,
            record,
            live_permit: None,
        },
        review,
    )?;
    Ok("Exact TUN recovery completed. Recorded protection released; subsequent OS traffic is not protected by Theia.".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_confirmation_refuses_every_changed_digest_byte() {
        let observed = [0x5a; 32];
        assert!(require_confirmation(observed, observed).is_ok());
        for index in 0..observed.len() {
            let mut supplied = observed;
            supplied[index] ^= 1;
            assert_eq!(
                require_confirmation(supplied, observed).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn release_requires_both_views_absent_and_no_conflict() {
        let identity = Some(CaptureIdentity { luid: 7, index: 8 });
        for phase in [Phase::Pending, Phase::ReleaseAuthorized] {
            for guard in [
                Observation::Absent,
                Observation::Exact,
                Observation::Conflict,
            ] {
                for capture in [None, identity] {
                    for pnp in [false, true] {
                        let expected =
                            if guard == Observation::Conflict || (capture.is_some() && !pnp) {
                                Review::Conflict
                            } else if pnp {
                                if phase == Phase::Pending && guard == Observation::Exact {
                                    Review::CapturePresent {
                                        capture,
                                        kind: DeviceKind::Installed,
                                    }
                                } else {
                                    Review::Conflict
                                }
                            } else {
                                Review::Ready { guard, phase }
                            };
                        assert_eq!(
                            classify(guard, capture, pnp.then_some(DeviceKind::Installed), phase),
                            expected
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn phantom_device_is_not_release_ready() {
        assert_eq!(
            classify(
                Observation::Exact,
                None,
                Some(DeviceKind::Installed),
                Phase::Pending
            ),
            Review::CapturePresent {
                capture: None,
                kind: DeviceKind::Installed
            }
        );
        assert_eq!(
            classify(
                Observation::Absent,
                None,
                Some(DeviceKind::Installed),
                Phase::Pending
            ),
            Review::Conflict
        );
    }
    #[test]
    fn creation_stub_cannot_be_confused_with_a_live_or_released_capture() {
        assert_eq!(
            classify(
                Observation::Exact,
                None,
                Some(DeviceKind::Stub),
                Phase::Pending
            ),
            Review::CapturePresent {
                capture: None,
                kind: DeviceKind::Stub
            }
        );
        assert_eq!(
            classify(
                Observation::Exact,
                Some(CaptureIdentity { luid: 7, index: 8 }),
                Some(DeviceKind::Stub),
                Phase::Pending
            ),
            Review::Conflict
        );
        assert_eq!(
            classify(
                Observation::Exact,
                None,
                Some(DeviceKind::Stub),
                Phase::ReleaseAuthorized
            ),
            Review::Conflict
        );
    }
    #[derive(Default)]
    struct Faults {
        calls: Vec<&'static str>,
        fail: Option<usize>,
    }

    impl Faults {
        fn step(&mut self, name: &'static str) -> io::Result<()> {
            let at = self.calls.len();
            self.calls.push(name);
            if self.fail == Some(at) {
                Err(denied())
            } else {
                Ok(())
            }
        }
    }

    impl RecoverySteps for Faults {
        fn verify(&mut self, _: Review) -> io::Result<()> {
            self.step("verify")
        }
        fn cleanup(&mut self, _: Option<CaptureIdentity>, _: DeviceKind) -> io::Result<()> {
            self.step("cleanup")
        }
        fn confirm_absent(&mut self) -> io::Result<()> {
            self.step("absence")
        }
        fn authorize(&mut self) -> io::Result<()> {
            self.step("durable_release")
        }
        fn release(&mut self) -> io::Result<()> {
            self.step("release")
        }
        fn finish(&mut self) -> io::Result<()> {
            self.step("finish")
        }
    }

    #[test]
    fn production_recovery_sequence_stops_at_every_uncertain_step() {
        let with_capture = [
            "verify",
            "cleanup",
            "absence",
            "durable_release",
            "absence",
            "release",
            "finish",
        ];
        let without_capture = [
            "verify",
            "absence",
            "durable_release",
            "absence",
            "release",
            "finish",
        ];
        let cases = [
            (
                Review::CapturePresent {
                    capture: Some(CaptureIdentity { luid: 7, index: 8 }),
                    kind: DeviceKind::Installed,
                },
                with_capture.as_slice(),
            ),
            (
                Review::CapturePresent {
                    capture: None,
                    kind: DeviceKind::Installed,
                },
                with_capture.as_slice(),
            ),
            (
                Review::CapturePresent {
                    capture: None,
                    kind: DeviceKind::Stub,
                },
                with_capture.as_slice(),
            ),
            (
                Review::Ready {
                    guard: Observation::Exact,
                    phase: Phase::Pending,
                },
                without_capture.as_slice(),
            ),
            (
                Review::Ready {
                    guard: Observation::Absent,
                    phase: Phase::Pending,
                },
                without_capture.as_slice(),
            ),
            (
                Review::Ready {
                    guard: Observation::Exact,
                    phase: Phase::ReleaseAuthorized,
                },
                without_capture.as_slice(),
            ),
            (
                Review::Ready {
                    guard: Observation::Absent,
                    phase: Phase::ReleaseAuthorized,
                },
                without_capture.as_slice(),
            ),
        ];
        for (review, expected) in cases {
            for i in 0..expected.len() {
                let mut steps = Faults {
                    fail: Some(i),
                    ..Default::default()
                };
                assert!(execute(&mut steps, review).is_err(), "{review:?} at {i}");
                assert_eq!(steps.calls, expected[..=i], "{review:?} at {i}");
                if expected[i] != "finish" {
                    assert!(!steps.calls.contains(&"finish"));
                }
            }
            let mut steps = Faults::default();
            execute(&mut steps, review).unwrap();
            assert_eq!(steps.calls, expected);
        }
    }

    #[test]
    fn shared_disconnect_finalization_stops_at_each_failed_boundary() {
        let expected = ["absence", "durable_release", "absence", "release", "finish"];
        for i in 0..expected.len() {
            let mut steps = Faults {
                fail: Some(i),
                ..Default::default()
            };
            assert!(finalize_release(&mut steps, "tun_owner").is_err());
            assert_eq!(steps.calls, expected[..=i]);
        }
        let mut steps = Faults::default();
        finalize_release(&mut steps, "tun_owner").unwrap();
        assert_eq!(steps.calls, expected);
    }

    // A restartable durable-state model, not an OS/WFP test. Unlike the
    // call-order fixture, mutate before faulting to represent a crash
    // between an operation and its successful readback.
    struct InterruptedRelease {
        journal: Option<Phase>,
        guard: Observation,
        capture: Option<CaptureIdentity>,
        fail_after: Option<&'static str>,
        capture_after_authorize: Option<CaptureIdentity>,
    }

    impl InterruptedRelease {
        fn review(&self) -> Review {
            classify(
                self.guard,
                self.capture,
                self.capture.map(|_| DeviceKind::Installed),
                self.journal.expect("pending transaction"),
            )
        }

        fn after(&self, step: &'static str) -> io::Result<()> {
            if self.fail_after == Some(step) {
                Err(io::ErrorKind::Interrupted.into())
            } else {
                Ok(())
            }
        }
    }

    impl RecoverySteps for InterruptedRelease {
        fn verify(&mut self, review: Review) -> io::Result<()> {
            if self.review() != review {
                return Err(denied());
            }
            Ok(())
        }

        fn cleanup(
            &mut self,
            capture: Option<CaptureIdentity>,
            kind: DeviceKind,
        ) -> io::Result<()> {
            assert_eq!(self.guard, Observation::Exact);
            assert_eq!(self.journal, Some(Phase::Pending));
            assert_eq!(self.capture, capture);
            assert_eq!(kind, DeviceKind::Installed);
            self.capture = None;
            self.after("cleanup")
        }

        fn confirm_absent(&mut self) -> io::Result<()> {
            if self.capture.is_some() || self.journal.is_none() {
                return Err(denied());
            }
            Ok(())
        }

        fn authorize(&mut self) -> io::Result<()> {
            assert!(self.capture.is_none());
            assert!(self.journal.is_some());
            self.journal = Some(Phase::ReleaseAuthorized);
            self.capture = self.capture_after_authorize.take();
            self.after("authorize")
        }

        fn release(&mut self) -> io::Result<()> {
            assert_eq!(self.journal, Some(Phase::ReleaseAuthorized));
            assert!(self.capture.is_none());
            assert_ne!(self.guard, Observation::Conflict);
            self.guard = Observation::Absent;
            self.after("release")
        }

        fn finish(&mut self) -> io::Result<()> {
            assert_eq!(self.journal, Some(Phase::ReleaseAuthorized));
            assert!(self.capture.is_none());
            assert_eq!(self.guard, Observation::Absent);
            self.journal = None;
            self.after("finish")
        }
    }

    #[test]
    fn interrupted_mutation_restarts_from_observed_state_without_old_confirmation() {
        let capture = Some(CaptureIdentity { luid: 7, index: 8 });
        let record = Record::test_pending(capture);
        let initial = Review::CapturePresent {
            capture,
            kind: DeviceKind::Installed,
        };
        let old_pin = confirmation(&record, initial).unwrap();
        for (stage, phase, guard) in [
            ("cleanup", Some(Phase::Pending), Observation::Exact),
            (
                "authorize",
                Some(Phase::ReleaseAuthorized),
                Observation::Exact,
            ),
            (
                "release",
                Some(Phase::ReleaseAuthorized),
                Observation::Absent,
            ),
            ("finish", None, Observation::Absent),
        ] {
            let mut state = InterruptedRelease {
                journal: Some(Phase::Pending),
                guard: Observation::Exact,
                capture,
                fail_after: Some(stage),
                capture_after_authorize: None,
            };
            assert_eq!(
                execute(&mut state, initial).unwrap_err().kind(),
                io::ErrorKind::Interrupted
            );
            assert_eq!(state.capture, None, "{stage}");
            assert_eq!(state.journal, phase, "{stage}");
            assert_eq!(state.guard, guard, "{stage}");
            // Completion after a failed acknowledgment is already final.
            if let Some(phase) = phase {
                let fresh = state.review();
                assert_eq!(fresh, Review::Ready { guard, phase });
                // The durable marker changes the encoded journal as well
                // as the reviewed observation. Keep both inputs consistent.
                let current_record = record.test_with_phase(phase);
                let fresh_pin = confirmation(&current_record, fresh).unwrap();
                assert!(require_confirmation(old_pin, fresh_pin).is_err());
                state.fail_after = None;
                execute(&mut state, fresh).unwrap();
            }
            assert_eq!(state.journal, None);
            assert_eq!(state.guard, Observation::Absent);
            assert_eq!(state.capture, None);
        }
    }

    #[test]
    fn capture_reappearance_after_durable_release_never_removes_guard() {
        let foreign = CaptureIdentity {
            luid: 19,
            index: 23,
        };
        let mut state = InterruptedRelease {
            journal: Some(Phase::Pending),
            guard: Observation::Exact,
            capture: None,
            fail_after: None,
            capture_after_authorize: Some(foreign),
        };
        let review = state.review();
        assert_eq!(
            execute(&mut state, review).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(state.capture, Some(foreign));
        assert_eq!(state.journal, Some(Phase::ReleaseAuthorized));
        assert_eq!(state.guard, Observation::Exact);

        // A restart must also refuse the newly observed conflict. The
        // earlier authorization is not permission to remove this device.
        let review = state.review();
        assert_eq!(review, Review::Conflict);
        assert!(execute(&mut state, review).is_err());
        assert_eq!(state.capture, Some(foreign));
        assert_eq!(state.guard, Observation::Exact);
        assert_eq!(state.journal, Some(Phase::ReleaseAuthorized));
    }

    #[test]
    fn recovery_confirmation_binds_transaction_and_exact_capture_identity() {
        let capture = Some(CaptureIdentity { luid: 7, index: 8 });
        let record = Record::test_pending(capture);
        let other = Record::test_pending(capture);
        let review = Review::CapturePresent {
            capture,
            kind: DeviceKind::Installed,
        };
        let pin = confirmation(&record, review).unwrap();
        assert_eq!(confirmation(&record, review).unwrap(), pin);
        assert!(require_confirmation(pin, confirmation(&other, review).unwrap()).is_err());
        for changed in [
            Review::CapturePresent {
                capture: Some(CaptureIdentity { luid: 9, index: 8 }),
                kind: DeviceKind::Installed,
            },
            Review::CapturePresent {
                capture: Some(CaptureIdentity { luid: 7, index: 9 }),
                kind: DeviceKind::Installed,
            },
            Review::CapturePresent {
                capture: None,
                kind: DeviceKind::Installed,
            },
            Review::CapturePresent {
                capture: None,
                kind: DeviceKind::Stub,
            },
            Review::Ready {
                guard: Observation::Exact,
                phase: Phase::Pending,
            },
        ] {
            assert!(require_confirmation(pin, confirmation(&record, changed).unwrap()).is_err());
        }
        assert!(confirmation(&record, Review::Conflict).is_err());
    }

    #[test]
    fn production_recovery_conflict_never_mutates_and_absent_skips_cleanup() {
        let mut steps = Faults::default();
        assert!(execute(&mut steps, Review::Conflict).is_err());
        assert!(steps.calls.is_empty());
        execute(
            &mut steps,
            Review::Ready {
                guard: Observation::Absent,
                phase: Phase::ReleaseAuthorized,
            },
        )
        .unwrap();
        assert_eq!(
            steps.calls,
            [
                "verify",
                "absence",
                "durable_release",
                "absence",
                "release",
                "finish"
            ]
        );
    }
}
