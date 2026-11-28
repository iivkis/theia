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
        if stopped.is_err() || retired.is_err() || closed.is_err() || !self.owner.guard_verified() {
            self.fail_closed();
            return Err(Error::RecoveryRequired);
        }
        if self.owner.cleanup_capture().is_err() || !self.owner.guard_verified() {
            self.fail_closed();
            return Err(Error::RecoveryRequired);
        }
        if self.owner.release_guard().is_err() || self.owner.finish_intent().is_err() {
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
        fn preflight(&mut self) -> Result<(), Error> {
            self.step("preflight")
        }
        fn record_intent(&mut self) -> Result<(), Error> {
            self.step("intent")
        }
        fn install_guard(&mut self) -> Result<(), Error> {
            self.step("guard")?;
            self.guard = true;
            Ok(())
        }
        fn guard_verified(&mut self) -> bool {
            self.calls.push("verify guard");
            self.guard
        }
        fn create_adapter(&mut self) -> Result<(), Error> {
            self.step("adapter")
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
            self.step("cleanup")
        }
        fn release_guard(&mut self) -> Result<(), Error> {
            self.step("release")?;
            self.guard = false;
            Ok(())
        }
        fn finish_intent(&mut self) -> Result<(), Error> {
            self.step("finish")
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
}
