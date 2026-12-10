//! Runtime-owned policy publication and consent, independent of any egress.
use super::client_state::LocalPolicy;
use crate::client::ClientError;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};

pub(crate) fn stale_policy() -> ClientError {
    crate::traffic::dpi_policy_stale();
    ClientError::Open(crate::protocol::ErrorCode::PolicyDenied)
}

#[cfg(windows)]
struct LocalAuthority {
    digest: [u8; 32],
    live: Arc<dyn Fn() -> bool + Send + Sync>,
}

#[derive(Default)]
pub(crate) struct PolicyState {
    // Low bit is consent; every transition changes the generation in the
    // same atomic word. A revoke/re-enable cannot be missed by a live flow.
    enabled: AtomicU64,
    retired: AtomicBool,
    stun_enabled: AtomicU64,
    policy: std::sync::Mutex<Option<LocalPolicy>>,
    policy_epoch: AtomicU64,
    changed: tokio::sync::Notify,
    #[cfg(windows)]
    local: Option<LocalAuthority>,
}

/// Exact consent for a prepared local strategy. The STUN grant is separate
/// from the general Modify grant, and unrelated QUIC/TCP need not pin it.
#[derive(Clone, Copy)]
pub(super) struct ConsentWitness {
    modify: u64,
    stun: Option<u64>,
}

impl ConsentWitness {
    pub(super) fn current(self, state: &PolicyState) -> bool {
        state.modify_consent() == Some(self.modify)
            && self.stun.is_none_or(|generation| state.stun_consent() == Some(generation))
    }
}

impl PolicyState {
    /// A standalone authority is not a server snapshot. Its immutable
    /// guard owns the exact local publication, DNS pins and session scope.
    #[cfg(windows)]
    pub(crate) fn standalone(
        digest: [u8; 32],
        live: Arc<dyn Fn() -> bool + Send + Sync>,
        stun: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            enabled: AtomicU64::new(1),
            stun_enabled: AtomicU64::new(u64::from(stun)),
            policy_epoch: AtomicU64::new(1),
            local: Some(LocalAuthority { digest, live }),
            ..Self::default()
        })
    }

    fn set_consent(&self, state: &AtomicU64, enabled: bool) {
        // Reserve the largest even value as permanently disabled on
        // exhaustion; never wrap a generation into an old authorization.
        if state
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                if current == u64::MAX - 1 || (current & 1 != 0) == enabled {
                    None
                } else {
                    Some(current + 1)
                }
            })
            .is_ok()
        {
            self.changed.notify_waiters();
        }
    }

    pub(crate) fn set_enabled(&self, enabled: bool) {
        self.set_consent(&self.enabled, enabled);
    }

    pub(crate) fn set_stun_enabled(&self, enabled: bool) {
        self.set_consent(&self.stun_enabled, enabled);
    }

    fn consent_generation(state: &AtomicU64) -> Option<u64> {
        let current = state.load(Ordering::Acquire);
        (current & 1 != 0).then_some(current)
    }

    pub(super) fn modify_consent(&self) -> Option<u64> {
        Self::consent_generation(&self.enabled)
    }

    pub(super) fn stun_consent(&self) -> Option<u64> {
        Self::consent_generation(&self.stun_enabled)
    }

    pub(super) fn consent(&self, stun: bool) -> Option<ConsentWitness> {
        let witness = ConsentWitness {
            modify: self.modify_consent()?,
            stun: if stun { Some(self.stun_consent()?) } else { None },
        };
        witness.current(self).then_some(witness)
    }

    pub(crate) fn stun_enabled(&self) -> bool {
        self.enabled() && self.stun_consent().is_some()
    }

    pub(super) fn authorize_policy(&self, lease: Option<LocalPolicy>) {
        #[cfg(windows)]
        if self.local.is_some() {
            return;
        }
        if let Ok(mut policy) = self.policy.lock() {
            let next = if self.retired() { None } else { lease };
            let continuous = match (&*policy, &next) {
                (Some(old), Some(new)) => old.continues(new),
                (None, None) => true,
                _ => false,
            };
            if !continuous {
                self.policy_epoch.fetch_add(1, Ordering::AcqRel);
            }
            *policy = next;
            drop(policy);
            if !continuous {
                self.changed.notify_waiters();
            }
        }
    }

    /// The caller supplies its exact policy/flow/socket check. Notifications
    /// accelerate in-process changes; disk floor, TTL, OS scope and external
    /// ownership still need periodic validation even without a notification.
    pub(super) async fn wait_revoked(
        &self,
        check: impl Fn() -> Result<(), ClientError>,
    ) -> ClientError {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            // Register before checking so a concurrent revoke cannot fall
            // between the check and the wait. Never treat a wake as authority.
            let _ = changed.as_mut().enable();
            if let Err(error) = check() {
                return error;
            }
            tokio::select! {
                _ = &mut changed => {},
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {},
            }
        }
    }

    pub(crate) fn retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    /// Retired client generations cannot authorize any more user payload.
    /// Server auth-only Apply is a separate admission contract.
    pub(crate) fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        self.authorize_policy(None);
        self.changed.notify_waiters();
    }

    pub(crate) fn policy_current(&self, digest: [u8; 32]) -> bool {
        self.current_epoch(digest).is_some()
    }

    fn current_epoch(&self, digest: [u8; 32]) -> Option<u64> {
        #[cfg(windows)]
        if let Some(local) = &self.local {
            if self.retired() {
                return None;
            }
            if !(local.live)() {
                self.retired.store(true, Ordering::Release);
                self.changed.notify_waiters();
                return None;
            }
            return (local.digest == digest).then_some(1);
        }
        let mut policy = self.policy.lock().ok()?;
        if self.retired() {
            return None;
        }
        if policy.as_ref().is_some_and(|lease| !lease.valid_current()) {
            *policy = None;
            self.policy_epoch.fetch_add(1, Ordering::AcqRel);
            drop(policy);
            self.changed.notify_waiters();
            return None;
        }
        policy
            .as_ref()
            .filter(|lease| lease.matches_digest(digest))?;
        Some(self.policy_epoch.load(Ordering::Acquire))
    }

    pub(crate) fn policy_epoch(&self, digest: [u8; 32]) -> Result<u64, ClientError> {
        self.current_epoch(digest).ok_or_else(stale_policy)
    }

    pub(crate) fn check_policy(&self, digest: [u8; 32]) -> Result<(), ClientError> {
        if self.policy_current(digest) {
            Ok(())
        } else {
            Err(stale_policy())
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.modify_consent().is_some()
    }

    pub(crate) fn pin(self: &Arc<Self>, digest: [u8; 32]) -> Result<PolicyLease, ClientError> {
        Ok(PolicyLease {
            state: self.clone(),
            digest,
            epoch: self.policy_epoch(digest)?,
        })
    }
}

/// The exact accepted publication, not merely a digest that may reappear.
#[derive(Clone)]
pub(crate) struct PolicyLease {
    state: Arc<PolicyState>,
    digest: [u8; 32],
    epoch: u64,
}
impl PolicyLease {
    pub(crate) fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }
    pub(crate) fn check_owner(&self, owner: &Arc<PolicyState>) -> Result<(), ClientError> {
        if !Arc::ptr_eq(&self.state, owner) {
            return Err(stale_policy());
        }
        self.check()
    }
    pub(crate) fn check(&self) -> Result<(), ClientError> {
        if self.state.policy_epoch(self.digest)? != self.epoch {
            return Err(stale_policy());
        }
        Ok(())
    }
    pub(super) async fn wait_revoked(
        &self,
        check: impl Fn() -> Result<(), ClientError>,
    ) -> ClientError {
        self.state.wait_revoked(check).await
    }

    /// Protect authenticated resolution before a flow exists. Keep the
    /// exact publication pinned throughout the operation, not just its digest.
    pub(crate) async fn guard<T>(
        &self,
        operation: impl std::future::Future<Output = Result<T, ClientError>>,
    ) -> Result<T, ClientError> {
        let result = tokio::select! {
            biased;
            error = self.wait_revoked(|| self.check()) => return Err(error),
            result = operation => result?,
        };
        self.check()?;
        Ok(result)
    }

    pub(super) fn modify_consent(&self) -> Option<u64> {
        self.state.modify_consent()
    }

    #[cfg(test)]
    pub(crate) fn modify_enabled(&self) -> bool {
        self.modify_consent().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn standalone_revocation_is_irreversible_and_digest_bound() {
        let alive = Arc::new(AtomicBool::new(true));
        let check = alive.clone();
        let authority = PolicyState::standalone(
            [8; 32],
            Arc::new(move || check.load(Ordering::Acquire)),
            false,
        );
        assert!(authority.pin([7; 32]).is_err());
        let lease = authority.pin([8; 32]).unwrap();
        assert!(lease.check().is_ok());
        assert!(!authority.stun_enabled());
        alive.store(false, Ordering::Release);
        assert!(lease.check().is_err());
        alive.store(true, Ordering::Release);
        assert!(authority.pin([8; 32]).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn external_validity_is_checked_without_in_process_notification() {
        use std::time::Duration;
        let authority = Arc::new(PolicyState::default());
        let digest = [7; 32];
        authority.authorize_policy(Some(LocalPolicy::fixture(digest)));
        let lease = authority.pin(digest).unwrap();
        let external_live = AtomicBool::new(true);
        let expected = ClientError::Open(crate::protocol::ErrorCode::PolicyDenied);
        let started = tokio::time::Instant::now();
        let (error, ()) = tokio::join!(
            tokio::time::timeout(
                Duration::from_secs(2),
                lease.wait_revoked(|| {
                    lease.check()?;
                    if !external_live.load(Ordering::Acquire) {
                        return Err(ClientError::Open(crate::protocol::ErrorCode::PolicyDenied));
                    }
                    Ok(())
                })
            ),
            async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                external_live.store(false, Ordering::Release);
                // No notification: model disk/OS scope changing outside PolicyState.
            },
        );
        assert_eq!(error.unwrap(), expected);
        assert!(started.elapsed() >= Duration::from_secs(1));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn policy_guard_cancels_pending_resolution_and_rejects_republication() {
        use std::time::Duration;
        let authority = Arc::new(PolicyState::default());
        let digest = [7; 32];
        authority.authorize_policy(Some(LocalPolicy::fixture(digest)));
        let lease = authority.pin(digest).unwrap();
        let expected = ClientError::Open(crate::protocol::ErrorCode::PolicyDenied);
        let (sender, receiver) = tokio::sync::oneshot::channel::<()>();
        let pending = async move {
            let _sender = sender;
            std::future::pending::<Result<(), ClientError>>().await
        };
        let (result, ()) = tokio::join!(
            tokio::time::timeout(Duration::from_millis(500), lease.guard(pending)),
            async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                authority.authorize_policy(None);
                authority.authorize_policy(Some(LocalPolicy::fixture(digest)));
            },
        );
        assert_eq!(result.unwrap(), Err(expected));
        assert!(
            receiver.await.is_err(),
            "owned resolver future must be dropped"
        );
        assert!(authority
            .pin(digest)
            .unwrap()
            .guard(async { Ok(7) })
            .await
            .is_ok());
        let stale: Result<(), ClientError> = lease
            .guard(async { panic!("stale operation polled") })
            .await;
        assert!(stale.is_err());
    }

    #[test]
    fn consent_generations_are_independent_and_never_reused() {
        let state = PolicyState::default();
        assert!(state.consent(false).is_none());
        state.set_enabled(true);
        assert!(state.consent(true).is_none());
        state.set_stun_enabled(true);
        let general = state.consent(false).unwrap();
        let stun = state.consent(true).unwrap();
        state.set_enabled(true);
        state.set_stun_enabled(true);
        assert!(general.current(&state) && stun.current(&state));
        state.set_stun_enabled(false);
        state.set_stun_enabled(true);
        assert!(general.current(&state));
        assert!(!stun.current(&state));
        let fresh = state.consent(true).unwrap();
        state.set_enabled(false);
        state.set_enabled(true);
        assert!(!general.current(&state) && !fresh.current(&state));
        assert!(state.consent(true).unwrap().current(&state));
    }

    #[test]
    fn consent_generation_exhaustion_stays_disabled() {
        let state = PolicyState::default();
        state.enabled.store(u64::MAX - 2, Ordering::Release);
        let witness = state.consent(false).unwrap();
        state.set_enabled(false);
        state.set_enabled(true);
        assert!(!witness.current(&state));
        assert!(state.consent(false).is_none());
    }

    #[test]
    fn revocation_and_republication_cannot_revive_a_lease() {
        let authority = Arc::new(PolicyState::default());
        let digest = [7; 32];
        authority.authorize_policy(Some(LocalPolicy::fixture(digest)));
        let lease = authority.pin(digest).unwrap();
        authority.set_enabled(false);
        assert!(lease.check().is_ok());
        assert!(!lease.modify_enabled());
        authority.authorize_policy(None);
        authority.authorize_policy(Some(LocalPolicy::fixture(digest)));
        assert!(lease.check().is_err());
        let fresh = authority.pin(digest).unwrap();
        authority.retire();
        assert!(fresh.check().is_err());
        authority.authorize_policy(Some(LocalPolicy::fixture(digest)));
        assert!(authority.pin(digest).is_err());
    }
}
