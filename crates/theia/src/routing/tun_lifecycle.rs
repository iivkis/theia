//! Gate E candidate lifecycle sequencing. The native PlatformOwner must
//! implement exact journal/CAS operations; these interfaces grant no
//! capability and are not wired into product Connect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Idle,
    Ready,
    /// Capture may be stopped but the owner must retain the guard.
    GuardedRecovery,
    /// A native failure prevented confirmation of guard coverage.
    UnconfirmedRecovery,
    /// Durable release was authorized; exact readback confirms no owned
    /// capture or Guard remains. Journal completion still requires recovery.
    ReleasedRecovery,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum JournalState {
    #[default]
    Absent,
    Pending,
    ReleaseAuthorized,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Busy,
    NotAccepted,
    ConfirmationRequired,
    Native,
    RecoveryRequired,
}

/// All operations are bounded by the native owner, not the TUI. A failure
/// can occur after an OS mutation. Cleanup must compare recorded intent
/// with observed owned objects; no blind restore or foreign deletion.
pub trait PlatformOwner {
    /// Must be read from the protected, exact owner journal, not memory.
    fn journal_state(&mut self) -> Result<JournalState, Error>;
    fn preflight(&mut self) -> Result<(), Error>;
    fn record_intent(&mut self) -> Result<(), Error>;
    fn install_guard(&mut self) -> Result<(), Error>;
    fn guard_verified(&mut self) -> bool;
    fn create_adapter(&mut self) -> Result<(), Error>;
    fn install_routes(&mut self) -> Result<(), Error>;
    fn install_dns(&mut self) -> Result<(), Error>;
    fn verify_capture(&mut self) -> Result<(), Error>;
    fn open_admission(&mut self) -> Result<(), Error>;
    fn stop_admission(&mut self) -> Result<(), Error>;
    fn revoke_carriers(&mut self) -> Result<(), Error>;
    fn close_flows(&mut self) -> Result<(), Error>;
    /// Must restore DNS/routes/adapter by exact CAS in reverse dependency
    /// order, under the retained Guard, and verify absence of owned capture.
    fn cleanup_capture(&mut self) -> Result<(), Error>;
    /// Positive exact absence, not merely a failed verification query.
    fn capture_absent(&mut self) -> bool;
    fn guard_absent(&mut self) -> bool;
    /// Durable release marker, CAS against the exact pending journal.
    fn record_release_intent(&mut self) -> Result<(), Error>;
    /// Only after explicit scope release and confirmed cleanup. Must never
    /// delete a foreign filter or turn an uncertain cleanup into success.
    fn release_guard(&mut self) -> Result<(), Error>;
    /// Durable journal completion after exact cleanup and guard release.
    fn finish_intent(&mut self) -> Result<(), Error>;
}

/// This model has no product acceptance token. The private constructor
/// is intentionally used only by tests in this candidate stage.
pub struct Lifecycle<P> {
    owner: P,
    state: State,
    accepted: bool,
}
impl<P: PlatformOwner> Lifecycle<P> {
    pub fn unavailable(owner: P) -> Self {
        Self {
            owner,
            state: State::Idle,
            accepted: false,
        }
    }
    /// Reopen an existing owner for recovery, never for auto-activation.
    pub fn recovering(owner: P) -> Self {
        let mut this = Self::unavailable(owner);
        this.fail_closed();
        this
    }
    pub fn state(&self) -> State {
        self.state
    }

    pub fn connect(&mut self) -> Result<(), Error> {
        if self.state != State::Idle {
            return Err(Error::Busy);
        }
        if !self.accepted {
            return Err(Error::NotAccepted);
        }
        if self.owner.journal_state()? != JournalState::Absent {
            self.fail_closed();
            return Err(Error::RecoveryRequired);
        }
        self.owner.preflight()?;
        // From the first durable intent operation onward, any failure is
        // uncertain and requires explicit recovery. No automatic downgrade.
        let result: Result<(), Error> = (|| {
            self.owner.record_intent()?;
            self.owner.install_guard()?;
            if !self.owner.guard_verified() {
                return Err(Error::Native);
            }
            self.owner.create_adapter()?;
            self.owner.install_routes()?;
            self.owner.install_dns()?;
            self.owner.verify_capture()?;
            if !self.owner.guard_verified() {
                return Err(Error::Native);
            }
            self.owner.open_admission()?;
            Ok(())
        })();
        if result.is_err() {
            self.fail_closed();
            return Err(Error::RecoveryRequired);
        }
        self.state = State::Ready;
        Ok(())
    }

    /// Stop new admission and retire leases even if an earlier step fails.
    /// Guard state is independently observed, never inferred from an error.
    fn fail_closed(&mut self) {
        let _ = self.owner.stop_admission();
        let _ = self.owner.revoke_carriers();
        let _ = self.owner.close_flows();
        self.state = if self.owner.guard_verified() {
            State::GuardedRecovery
        } else if self.owner.journal_state() == Ok(JournalState::ReleaseAuthorized)
            && self.owner.capture_absent()
            && self.owner.guard_absent()
        {
            State::ReleasedRecovery
        } else {
            State::UnconfirmedRecovery
        };
    }

    pub fn network_changed(&mut self) {
        if self.state != State::Idle {
            self.fail_closed();
        }
    }

    /// An explicit confirmed scope release is mandatory. A stopped runtime
    /// is not permission to remove kernel protection automatically.
    pub fn disconnect(&mut self, confirmed_release: bool) -> Result<(), Error> {
        if self.state == State::Idle {
            return Ok(());
        }
        if !confirmed_release {
            return Err(Error::ConfirmationRequired);
        }
        let stopped = self.owner.stop_admission();
        let retired = self.owner.revoke_carriers();
        let closed = self.owner.close_flows();
        let result = (|| {
            stopped?;
            retired?;
            closed?;
            let journal = self.owner.journal_state()?;
            if journal == JournalState::Absent {
                // A failed intent write may have left no transaction. Only
                // positive absence allows reconciliation without deletion.
                return if self.owner.capture_absent() && self.owner.guard_absent() {
                    Ok(())
                } else {
                    Err(Error::RecoveryRequired)
                };
            }
            if self.owner.guard_verified() {
                self.owner.cleanup_capture()?;
                if !self.owner.capture_absent() || !self.owner.guard_verified() {
                    return Err(Error::RecoveryRequired);
                }
                if journal == JournalState::Pending {
                    self.owner.record_release_intent()?;
                }
                if self.owner.journal_state()? != JournalState::ReleaseAuthorized {
                    return Err(Error::RecoveryRequired);
                }
                self.owner.release_guard()?;
            } else {
                // Crash after release, or activation before guard install.
                // No mutation is permitted without exact positive absence.
                if !self.owner.capture_absent() || !self.owner.guard_absent() {
                    return Err(Error::RecoveryRequired);
                }
                if journal == JournalState::Pending {
                    self.owner.record_release_intent()?;
                }
            }
            if self.owner.journal_state()? != JournalState::ReleaseAuthorized
                || !self.owner.capture_absent()
                || !self.owner.guard_absent()
            {
                return Err(Error::RecoveryRequired);
            }
            self.owner.finish_intent()?;
            if self.owner.journal_state()? != JournalState::Absent {
                return Err(Error::RecoveryRequired);
            }
            Ok(())
        })();
        if result.is_err() {
            self.fail_closed();
            return Err(Error::RecoveryRequired);
        }
        self.state = State::Idle;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Fixture {
        calls: Vec<&'static str>,
        fail: Option<&'static str>,
        guard: bool,
        capture: bool,
        unknown: bool,
        journal: JournalState,
    }
    impl Fixture {
        fn step(&mut self, name: &'static str) -> Result<(), Error> {
            self.calls.push(name);
            if self.fail == Some(name) {
                Err(Error::Native)
            } else {
                Ok(())
            }
        }
    }
    impl PlatformOwner for Fixture {
        fn journal_state(&mut self) -> Result<JournalState, Error> {
            Ok(self.journal)
        }
        fn preflight(&mut self) -> Result<(), Error> {
            self.step("preflight")
        }
        fn record_intent(&mut self) -> Result<(), Error> {
            self.step("intent")?;
            self.journal = JournalState::Pending;
            Ok(())
        }
        fn install_guard(&mut self) -> Result<(), Error> {
            self.step("guard")?;
            self.guard = true;
            Ok(())
        }
        fn guard_verified(&mut self) -> bool {
            self.calls.push("verify guard");
            self.guard && !self.unknown
        }
        fn create_adapter(&mut self) -> Result<(), Error> {
            self.step("adapter")?;
            self.capture = true;
            Ok(())
        }
        fn install_routes(&mut self) -> Result<(), Error> {
            self.step("routes")
        }
        fn install_dns(&mut self) -> Result<(), Error> {
            self.step("dns")
        }
        fn verify_capture(&mut self) -> Result<(), Error> {
            self.step("verify capture")
        }
        fn open_admission(&mut self) -> Result<(), Error> {
            self.step("admit")
        }
        fn stop_admission(&mut self) -> Result<(), Error> {
            self.step("stop")
        }
        fn revoke_carriers(&mut self) -> Result<(), Error> {
            self.step("revoke")
        }
        fn close_flows(&mut self) -> Result<(), Error> {
            self.step("close")
        }
        fn cleanup_capture(&mut self) -> Result<(), Error> {
            self.step("cleanup")?;
            self.capture = false;
            Ok(())
        }
        fn capture_absent(&mut self) -> bool {
            !self.capture && !self.unknown
        }
        fn guard_absent(&mut self) -> bool {
            !self.guard && !self.unknown
        }
        fn record_release_intent(&mut self) -> Result<(), Error> {
            self.step("release intent")?;
            self.journal = JournalState::ReleaseAuthorized;
            Ok(())
        }
        fn release_guard(&mut self) -> Result<(), Error> {
            self.step("release")?;
            self.guard = false;
            Ok(())
        }
        fn finish_intent(&mut self) -> Result<(), Error> {
            self.step("finish")?;
            self.journal = JournalState::Absent;
            Ok(())
        }
    }
    fn accepted() -> Lifecycle<Fixture> {
        Lifecycle {
            owner: Fixture::default(),
            state: State::Idle,
            accepted: true,
        }
    }
    #[test]
    fn unavailable_never_touches_platform() {
        let mut model = Lifecycle::unavailable(Fixture::default());
        assert_eq!(model.connect(), Err(Error::NotAccepted));
        assert!(model.owner.calls.is_empty());
    }
    #[test]
    fn admission_last_and_explicit_release_only_after_cleanup() {
        let mut model = accepted();
        model.connect().unwrap();
        assert_eq!(
            model.owner.calls,
            [
                "preflight",
                "intent",
                "guard",
                "verify guard",
                "adapter",
                "routes",
                "dns",
                "verify capture",
                "verify guard",
                "admit"
            ]
        );
        assert_eq!(model.state(), State::Ready);
        assert_eq!(model.disconnect(false), Err(Error::ConfirmationRequired));
        assert!(model.owner.guard);
        model.disconnect(true).unwrap();
        assert_eq!(
            &model.owner.calls[10..],
            [
                "stop",
                "revoke",
                "close",
                "verify guard",
                "cleanup",
                "verify guard",
                "release intent",
                "release",
                "finish"
            ]
        );
        assert_eq!(model.state(), State::Idle);
    }
    #[test]
    fn every_activation_failure_revokes_without_releasing_guard() {
        for phase in [
            "intent",
            "guard",
            "adapter",
            "routes",
            "dns",
            "verify capture",
            "admit",
        ] {
            let mut model = accepted();
            model.owner.fail = Some(phase);
            assert_eq!(model.connect(), Err(Error::RecoveryRequired));
            assert_ne!(model.state(), State::Ready);
            assert!(model.owner.calls.contains(&"stop"));
            assert!(model.owner.calls.contains(&"revoke"));
            assert!(model.owner.calls.contains(&"close"));
            assert!(!model.owner.calls.contains(&"release"));
            assert_eq!(model.connect(), Err(Error::Busy));
        }
    }
    #[test]
    fn cleanup_conflict_and_network_change_retain_guard() {
        let mut model = accepted();
        model.connect().unwrap();
        model.network_changed();
        assert_eq!(model.state(), State::GuardedRecovery);
        model.owner.fail = Some("cleanup");
        assert_eq!(model.disconnect(true), Err(Error::RecoveryRequired));
        assert!(model.owner.guard);
        assert!(!model.owner.calls.contains(&"release"));
        model.owner.fail = None;
        model.disconnect(true).unwrap();
        assert_eq!(model.state(), State::Idle);
    }

    #[test]
    fn release_marker_failure_retains_guard() {
        let mut model = accepted();
        model.connect().unwrap();
        model.owner.fail = Some("release intent");
        assert_eq!(model.disconnect(true), Err(Error::RecoveryRequired));
        assert!(model.owner.guard);
        assert_eq!(model.owner.journal, JournalState::Pending);
        assert!(!model.owner.calls.contains(&"release"));
    }

    #[test]
    fn restart_after_release_completes_journal_without_second_release() {
        let mut model = accepted();
        model.connect().unwrap();
        model.owner.fail = Some("finish");
        assert_eq!(model.disconnect(true), Err(Error::RecoveryRequired));
        assert_eq!(model.state(), State::ReleasedRecovery);
        assert!(!model.owner.guard);
        let mut owner = model.owner;
        owner.fail = None;
        let mut recovered = Lifecycle::recovering(owner);
        assert_eq!(recovered.state(), State::ReleasedRecovery);
        assert_eq!(recovered.connect(), Err(Error::Busy));
        assert_eq!(
            recovered.disconnect(false),
            Err(Error::ConfirmationRequired)
        );
        recovered.disconnect(true).unwrap();
        assert_eq!(recovered.state(), State::Idle);
        assert_eq!(
            recovered
                .owner
                .calls
                .iter()
                .filter(|&&c| c == "release")
                .count(),
            1
        );
    }

    #[test]
    fn uncertain_readback_never_allows_release_or_journal_completion() {
        let mut model = accepted();
        model.connect().unwrap();
        model.owner.unknown = true;
        assert_eq!(model.disconnect(true), Err(Error::RecoveryRequired));
        assert_eq!(model.state(), State::UnconfirmedRecovery);
        assert!(!model.owner.calls.contains(&"release"));
        assert!(!model.owner.calls.contains(&"finish"));
    }
}
