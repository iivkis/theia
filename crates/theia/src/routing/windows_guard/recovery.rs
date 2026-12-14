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
) -> io::Result<()> {
    let guard = || {
        matches!(journal.read(), Ok(Some(ref current)) if current == record)
            && matches!(observe(record.guard()), Ok(Observation::Exact))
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
    io_stage("tun_recovery", "confirm_capture_absent", || {
        steps.confirm_absent()
    })?;
    io_stage("tun_recovery", "authorize_release", || steps.authorize())?;
    io_stage("tun_recovery", "confirm_capture_absent", || {
        steps.confirm_absent()
    })?;
    io_stage("tun_recovery", "release_wfp", || steps.release())?;
    io_stage("tun_recovery", "finish_journal", || steps.finish())
}

struct NativeRecovery<'a> {
    journal: &'a MachineJournal,
    record: Record,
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
        cleanup_capture(self.journal, &self.record, capture, kind)
    }

    fn confirm_absent(&mut self) -> io::Result<()> {
        if !self.record.capture_absent()? || self.journal.read()?.as_ref() != Some(&self.record) {
            return Err(denied());
        }
        Ok(())
    }

    fn authorize(&mut self) -> io::Result<()> {
        if self.record.phase() == Phase::Pending {
            self.record = self.journal.authorize_release(&self.record)?;
        }
        Ok(())
    }

    fn release(&mut self) -> io::Result<()> {
        if self.record.phase() != Phase::ReleaseAuthorized {
            return Err(denied());
        }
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
