//! Elevated offline recovery of an interrupted machine transaction.
//! No configuration file, internet, driver download or UI dependency.
//! Do not reconstruct missing identity or remove foreign WFP objects.
use super::{
    denied,
    journal::{encode, MachineJournal, Phase, Record},
    observe, release, Observation,
};
use sha2::{Digest, Sha256};
use std::io;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Review {
    Ready { guard: Observation, phase: Phase },
    CapturePresent,
    Conflict,
}
fn classify(guard: Observation, capture_present: bool, phase: Phase) -> Review {
    if guard == Observation::Conflict {
        Review::Conflict
    } else if capture_present {
        Review::CapturePresent
    } else {
        Review::Ready { guard, phase }
    }
}

fn snapshot(record: &Record) -> io::Result<Review> {
    Ok(classify(
        observe(record.guard())?,
        record.observed_capture()?.is_some(),
        record.phase(),
    ))
}

fn confirmation(record: &Record, review: Review) -> io::Result<[u8; 32]> {
    let Review::Ready { guard, phase } = review else {
        return Err(denied());
    };
    let mut hash = Sha256::new();
    hash.update(b"theia/f20/machine-recovery/release/v1\0");
    hash.update(encode(record)?);
    hash.update([match guard {
        Observation::Absent => 0,
        Observation::Exact => 1,
        Observation::Conflict => return Err(denied()),
    }]);
    hash.update([match phase {
        Phase::Pending => 0,
        Phase::ReleaseAuthorized => 1,
    }]);
    Ok(hash.finalize().into())
}

fn hex(bytes: [u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// Preview binds exact protected intent and observed state. Explicit release
/// is possible only with positive capture absence and exact/absent Guard.
/// A remaining adapter, foreign reference, unreadable BFE or ACL mismatch
/// is a recovery conflict, not permission to reset system networking.
pub fn review_or_release(confirm: Option<[u8; 32]>) -> io::Result<String> {
    let _mode = crate::windows_mode::ModeLease::machine()?;
    let Some(journal) = MachineJournal::acquire_existing()? else {
        return if confirm.is_none() {
            Ok("No recorded TUN owner transaction. WFP was not changed.".to_owned())
        } else {
            Err(denied())
        };
    };
    let Some(record) = journal.read()? else {
        return if confirm.is_none() {
            Ok("No recorded TUN owner transaction. WFP was not changed.".to_owned())
        } else {
            Err(denied())
        };
    };
    let review = snapshot(&record)?;
    match review {
        Review::Conflict => return Err(denied()),
        Review::CapturePresent => {
            return if confirm.is_none() {
                Ok("Recovery required: the recorded adapter still exists. Guard retained; adapter cleanup must finish before release.".to_owned())
            } else {
                Err(denied())
            }
        }
        Review::Ready { .. } => {}
    }
    let digest = confirmation(&record, review)?;
    let Some(confirm) = confirm else {
        return Ok(format!("Recorded adapter absent. Guard: {:?}. Recovery preview only. Explicit release removes only exact owned WFP objects; subsequent network traffic is not protected by Theia.\nRun: theia anti-dpi tun-recover --confirm {}", match review { Review::Ready { guard, .. } => guard, _ => return Err(denied()) }, hex(digest)));
    };
    if confirm != digest
        || journal.read()?.as_ref() != Some(&record)
        || snapshot(&record)? != review
    {
        return Err(denied());
    }
    let authorized = match record.phase() {
        Phase::Pending => journal.authorize_release(&record)?,
        Phase::ReleaseAuthorized => record,
    };
    // Persist release intent before deletion, re-observe capture and WFP.
    if journal.read()?.as_ref() != Some(&authorized) || authorized.observed_capture()?.is_some() {
        return Err(denied());
    }
    release(authorized.guard())?;
    journal.finish(&authorized)?;
    Ok("Exact TUN recovery completed. Recorded protection released; subsequent OS traffic is not protected by Theia.".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn release_requires_absent_capture_and_no_conflict() {
        for phase in [Phase::Pending, Phase::ReleaseAuthorized] {
            for guard in [Observation::Absent, Observation::Exact] {
                assert_eq!(
                    classify(guard, false, phase),
                    Review::Ready { guard, phase }
                );
                assert_eq!(classify(guard, true, phase), Review::CapturePresent);
            }
            assert_eq!(
                classify(Observation::Conflict, false, phase),
                Review::Conflict
            );
            assert_eq!(
                classify(Observation::Conflict, true, phase),
                Review::Conflict
            );
        }
    }
}
