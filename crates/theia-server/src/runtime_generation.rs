//! Server runtime generation transactions. Product-specific validation,
//! preparation and listener ownership remain at the composition boundary.
//! Never expose the writer locks to callers; all changes are serialized here.
use crate::{
    error::LiveAuthError,
    quota::{Ledger, Limits},
};
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
    time::Instant,
};

/// An immutable runtime view with its own authoritative authorization cell.
pub trait GenerationView {
    type Document;
    type Authorization;

    fn revision(&self) -> Result<u64, LiveAuthError>;
    fn publish(&self, authorization: Self::Authorization) -> Result<u64, LiveAuthError>;
    fn close_new_admission(&self) -> Result<(), LiveAuthError>;
    fn document(&self) -> &Arc<Self::Document>;
    fn quota_limits(&self) -> Limits;
}

/// Only the existing owning carrier may implement status and retirement.
/// Retirement stops new admission; established flows retain their leases.
pub trait Carrier {
    type Status;

    fn status(&self) -> Option<Self::Status>;
    fn retire(&self);
}

pub type RealityMap<R> = HashMap<String, ([u8; 32], Arc<R>)>;

pub struct Runtime<V: GenerationView, R> {
    current: RwLock<Arc<V>>,
    // Only advisory metadata crosses IPC; TLS rollback material stays with
    // the owning supervisor.
    rollback_until: RwLock<Option<Instant>>,
    restart_rollback: RwLock<Option<(u64, Instant, Instant)>>,
    auth_rollback: RwLock<Option<AuthRollback<V::Document>>>,
    reality: RwLock<RealityMap<R>>,
}

struct AuthRollback<D> {
    document: Arc<D>,
    revision: u64,
    until: Instant,
}

impl<V: GenerationView, R: Carrier> Runtime<V, R> {
    pub fn new(initial: V) -> Self {
        Self {
            current: RwLock::new(Arc::new(initial)),
            rollback_until: RwLock::new(None),
            restart_rollback: RwLock::new(None),
            auth_rollback: RwLock::new(None),
            reality: RwLock::new(RealityMap::new()),
        }
    }

    pub fn with_reality(mut self, entries: RealityMap<R>) -> Self {
        self.reality = RwLock::new(entries);
        self
    }

    pub fn reality_status(&self, id: &str, manifest: [u8; 32]) -> Option<Option<R::Status>> {
        let (view, live) = {
            let view = self.current.read().ok()?.clone();
            let map = self.reality.read().ok()?;
            let (expected, live) = map.get(id)?;
            if *expected != manifest {
                return None;
            }
            (view, live.clone())
        };
        // Never hold the runtime lock while reading the route table:
        // same-port Apply acquires these locks in the opposite order.
        let status = live.status();
        let current = self.current.read().ok()?;
        if !Arc::ptr_eq(&current, &view) {
            return None;
        }
        Some(status)
    }

    /// Advisory rollback readiness. Never returns certificates, keys or
    /// fingerprints; a fresh CAS recheck is mandatory on Apply.
    pub fn rollback_status(&self) -> Option<(u64, u64)> {
        let view = self.current.read().ok()?;
        let until = (*self.rollback_until.read().ok()?)?;
        let remaining = until.checked_duration_since(Instant::now())?;
        let revision = view.revision().ok()?;
        Some((revision, remaining.as_secs().saturating_add(1)))
    }

    pub fn set_restart_rollback(&self, slot: Option<(u64, Instant, Instant)>) {
        if let Ok(mut guard) = self.restart_rollback.write() {
            *guard = slot;
        }
    }
    pub fn restart_rollback_status(&self) -> Option<(u64, u64)> {
        let view = self.current.read().ok()?;
        let revision = view.revision().ok()?;
        let mut slot = self.restart_rollback.write().ok()?;
        let (expected, ready, until) = (*slot)?;
        let now = Instant::now();
        if expected != revision || now >= until {
            *slot = None;
            return None;
        }
        if now < ready {
            return None;
        }
        Some((
            revision,
            until
                .saturating_duration_since(now)
                .as_secs()
                .saturating_add(1)
                .min(300),
        ))
    }
    pub fn set_rollback_until(&self, deadline: Option<Instant>) {
        if let Ok(mut slot) = self.rollback_until.write() {
            *slot = deadline;
        }
    }

    pub fn snapshot(&self) -> Result<Arc<V>, LiveAuthError> {
        self.current
            .read()
            .map(|guard| Arc::clone(&guard))
            .map_err(|_| LiveAuthError::Unavailable)
    }

    pub fn still_current(&self, view: &Arc<V>, revision: u64) -> bool {
        let Ok(guard) = self.current.read() else {
            return false;
        };
        Arc::ptr_eq(&guard, view) && view.revision() == Ok(revision)
    }

    /// A staged authorization cannot publish into a superseded view.
    /// Both callbacks run synchronously under the same runtime writer lock.
    pub fn commit_auth(
        &self,
        view: &Arc<V>,
        retain_rollback: bool,
        publish: impl FnOnce() -> Result<u64, LiveAuthError>,
        rebase: impl FnOnce() -> V,
    ) -> Result<u64, LiveAuthError> {
        let mut guard = self
            .current
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        if !Arc::ptr_eq(&guard, view) {
            return Err(LiveAuthError::StaleRevision);
        }
        let mut rollback = self
            .auth_rollback
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        let revision = publish()?;
        *rollback = if retain_rollback {
            Some(AuthRollback {
                document: view.document().clone(),
                revision,
                until: Instant::now() + std::time::Duration::from_secs(300),
            })
        } else {
            None
        };
        *guard = Arc::new(rebase());
        Ok(revision)
    }

    /// The caller performs the exact-byte durable CAS inside its checked
    /// authorization publication; a failure must never replace this view.
    pub fn commit_geodata(
        &self,
        view: &Arc<V>,
        expected: u64,
        next: Arc<V>,
        publish: impl FnOnce() -> Result<u64, LiveAuthError>,
    ) -> Result<(), LiveAuthError> {
        let mut current = self
            .current
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        if !Arc::ptr_eq(&current, view) || view.revision()? != expected {
            return Err(LiveAuthError::StaleRevision);
        }
        let mut rollback = self
            .auth_rollback
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        publish()?;
        *rollback = None;
        *current = next;
        Ok(())
    }

    pub fn auth_rollback_status(&self) -> Option<(u64, u64)> {
        let current = self.current.read().ok()?;
        let mut slot = self.auth_rollback.write().ok()?;
        let revision = current.revision().ok()?;
        let remaining = slot.as_ref().and_then(|item| {
            (item.revision == revision)
                .then(|| item.until.checked_duration_since(Instant::now()))
                .flatten()
        });
        if let Some(remaining) = remaining {
            Some((revision, remaining.as_secs().saturating_add(1).min(300)))
        } else {
            *slot = None;
            None
        }
    }

    /// Clone only the previous authorization document, not TLS or trust
    /// snapshots. Revalidation runs outside the commit locks.
    pub fn auth_rollback_candidate(&self, view: &Arc<V>, expected: u64) -> Option<Arc<V::Document>> {
        let current = self.current.read().ok()?;
        if !Arc::ptr_eq(&current, view) || view.revision() != Ok(expected) {
            return None;
        }
        let slot = self.auth_rollback.read().ok()?;
        let item = slot.as_ref()?;
        if item.revision != expected || item.until <= Instant::now() {
            return None;
        }
        Some(item.document.clone())
    }

    /// One-shot rollback is a NEW auth revision. Never restore a previous
    /// publication, health, admission key or quota. Saved TOML is untouched.
    pub fn commit_auth_rollback(
        &self,
        view: &Arc<V>,
        candidate: &Arc<V::Document>,
        expected: u64,
        publish: impl FnOnce() -> Result<u64, LiveAuthError>,
        rebase: impl FnOnce() -> V,
    ) -> Result<u64, LiveAuthError> {
        let mut current = self
            .current
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        if !Arc::ptr_eq(&current, view) || view.revision() != Ok(expected) {
            return Err(LiveAuthError::StaleRevision);
        }
        let mut slot = self
            .auth_rollback
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        let Some(item) = slot.as_ref() else {
            return Err(LiveAuthError::StaleRevision);
        };
        if item.revision != expected
            || item.until <= Instant::now()
            || !Arc::ptr_eq(&item.document, candidate)
        {
            return Err(LiveAuthError::StaleRevision);
        }
        let next = publish()?;
        *current = Arc::new(rebase());
        *slot = None;
        Ok(next)
    }

    /// Same-port identity rotation: one short writer CAS for the persisted
    /// management snapshot and a staged authorization revision. The caller
    /// has pre-built BOTH H2+H3 configs and already acquired all H2 locks,
    /// so the final transport swap itself is infallible and synchronous.
    ///
    /// Old tunnels keep their negotiated TLS and shared authorization cell.
    /// Rejected stale/foreign snapshots do not invoke the swap closure.
    pub fn commit_tls_rotation(
        &self,
        previous: &Arc<V>,
        expected: u64,
        next: V,
        authorization: V::Authorization,
        swap_new_tls: impl FnOnce(),
    ) -> Result<u64, LiveAuthError> {
        let mut guard = self
            .current
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        if !Arc::ptr_eq(&guard, previous) || previous.revision()? != expected {
            return Err(LiveAuthError::StaleRevision);
        }
        let next_revision = expected
            .checked_add(1)
            .ok_or(LiveAuthError::RevisionExhausted)?;
        let actual = previous.publish(authorization)?;
        if actual != next_revision {
            return Err(LiveAuthError::StaleRevision);
        }
        swap_new_tls();
        *guard = Arc::new(next);
        Ok(actual)
    }

    /// Same listener set, different independently enrolled REALITY root.
    /// The supervisor holds the route and previous admission gate locks.
    /// Only one changed manifest is installed; no old root rollback slot.
    pub fn commit_reality_replacement(
        &self,
        previous: &Arc<V>,
        expected: u64,
        next: V,
        authorization: V::Authorization,
        replacement: (&str, [u8; 32], [u8; 32]),
        swap: impl FnOnce(),
    ) -> Result<u64, LiveAuthError> {
        let mut guard = self
            .current
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        if !Arc::ptr_eq(&guard, previous) || previous.revision()? != expected {
            return Err(LiveAuthError::StaleRevision);
        }
        let mut reality = self
            .reality
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        let (id, old_manifest, new_manifest) = replacement;
        let entry = reality.get_mut(id).ok_or(LiveAuthError::Unavailable)?;
        if entry.0 != old_manifest || old_manifest == new_manifest {
            return Err(LiveAuthError::StaleRevision);
        }
        let mut rollback = self
            .auth_rollback
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        let revision = previous.publish(authorization)?;
        swap();
        entry.0 = new_manifest;
        *rollback = None;
        *guard = Arc::new(next);
        Ok(revision)
    }

    /// M4.2j: one guarded quota limit/revision publication. The shared
    /// ledger counts ALL held H2+H3 permits, including those created before
    /// cutover. A cap smaller than occupancy creates admission debt; no
    /// currently authenticated stream or transport is forcibly revoked.
    pub fn commit_quota(
        &self,
        previous: &Arc<V>,
        expected: u64,
        next: V,
        authorization: V::Authorization,
        ledger: &Ledger,
    ) -> Result<u64, LiveAuthError> {
        let mut guard = self
            .current
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        if !Arc::ptr_eq(&guard, previous) || previous.revision()? != expected {
            return Err(LiveAuthError::StaleRevision);
        }
        let expected_next = expected
            .checked_add(1)
            .ok_or(LiveAuthError::RevisionExhausted)?;
        let mut rollback = self
            .auth_rollback
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        let held = ledger
            .prepare_resize(next.quota_limits())
            .map_err(|_| LiveAuthError::Unavailable)?;
        // No fallible quota action after revision publication: held.commit
        // sets two small integers under the already acquired ledger lock.
        let revision = previous.publish(authorization)?;
        debug_assert_eq!(revision, expected_next);
        held.commit();
        *rollback = None;
        *guard = Arc::new(next);
        Ok(revision)
    }

    /// Partial listener edit: retained contexts keep the same AuthCell
    /// and ledger; removed grants disappear at the same revision. New
    /// listeners were fully bound before this method, but are not serving.
    pub fn commit_partial_layout(
        &self,
        previous: &Arc<V>,
        expected: u64,
        next: V,
        auth: V::Authorization,
        removed: &std::collections::HashSet<String>,
        added: RealityMap<R>,
    ) -> Result<u64, LiveAuthError> {
        let mut current = self
            .current
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        if !Arc::ptr_eq(&current, previous) || previous.revision()? != expected {
            return Err(LiveAuthError::StaleRevision);
        }
        let mut reality = self
            .reality
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        if added.keys().any(|id| reality.contains_key(id)) {
            return Err(LiveAuthError::RequiresRestart);
        }
        let mut rollback = self
            .auth_rollback
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        let revision = previous.publish(auth)?;
        reality.retain(|id, (_, carrier)| {
            if removed.contains(id) {
                carrier.retire();
                false
            } else {
                true
            }
        });
        reality.extend(added);
        *rollback = None;
        *current = Arc::new(next);
        Ok(revision)
    }

    /// Linearization point for a prepared fresh-port listener generation.
    /// Deny new admission on the former generation before publishing its successor.
    pub fn commit_restart_with_reality(
        &self,
        previous: &Arc<V>,
        expected: u64,
        next: V,
        reality: RealityMap<R>,
    ) -> Result<(), LiveAuthError> {
        let mut guard = self
            .current
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        if !Arc::ptr_eq(&guard, previous) || previous.revision()? != expected {
            return Err(LiveAuthError::StaleRevision);
        }
        if next.revision()?
            != expected
                .checked_add(1)
                .ok_or(LiveAuthError::RevisionExhausted)?
        {
            return Err(LiveAuthError::StaleRevision);
        }
        let mut old_reality = self
            .reality
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        let mut rollback = self
            .auth_rollback
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        previous.close_new_admission()?;
        for (_, carrier) in old_reality.values() {
            carrier.retire();
        }
        *old_reality = reality;
        *rollback = None;
        *guard = Arc::new(next);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::HashSet,
        sync::atomic::{AtomicBool, AtomicU64, Ordering},
        time::Duration,
    };

    struct Auth {
        revision: AtomicU64,
        closed: AtomicBool,
    }

    struct Stage {
        owner: Arc<Auth>,
        expected: u64,
    }

    struct View {
        document: Arc<u32>,
        auth: Arc<Auth>,
        limits: Limits,
    }

    impl View {
        fn new(document: u32, revision: u64) -> Self {
            Self {
                document: Arc::new(document),
                auth: Arc::new(Auth {
                    revision: AtomicU64::new(revision),
                    closed: AtomicBool::new(false),
                }),
                limits: Limits {
                    per_user: 2,
                    total: 2,
                },
            }
        }

        fn rebase(&self, document: Arc<u32>) -> Self {
            Self {
                document,
                auth: self.auth.clone(),
                limits: self.limits,
            }
        }

        fn stage(&self, expected: u64) -> Stage {
            Stage {
                owner: self.auth.clone(),
                expected,
            }
        }
    }

    impl GenerationView for View {
        type Document = u32;
        type Authorization = Stage;

        fn revision(&self) -> Result<u64, LiveAuthError> {
            Ok(self.auth.revision.load(Ordering::Acquire))
        }

        fn publish(&self, stage: Stage) -> Result<u64, LiveAuthError> {
            if !Arc::ptr_eq(&self.auth, &stage.owner) {
                return Err(LiveAuthError::ForeignStage);
            }
            if self.auth.closed.load(Ordering::Acquire) {
                return Err(LiveAuthError::StaleRevision);
            }
            let next = stage
                .expected
                .checked_add(1)
                .ok_or(LiveAuthError::RevisionExhausted)?;
            self.auth
                .revision
                .compare_exchange(stage.expected, next, Ordering::AcqRel, Ordering::Acquire)
                .map_err(|_| LiveAuthError::StaleRevision)?;
            Ok(next)
        }

        fn close_new_admission(&self) -> Result<(), LiveAuthError> {
            self.auth.closed.store(true, Ordering::Release);
            Ok(())
        }

        fn document(&self) -> &Arc<u32> {
            &self.document
        }

        fn quota_limits(&self) -> Limits {
            self.limits
        }
    }

    #[derive(Default)]
    struct Listener(AtomicBool);

    impl Carrier for Listener {
        type Status = bool;

        fn status(&self) -> Option<bool> {
            Some(!self.0.load(Ordering::Acquire))
        }

        fn retire(&self) {
            self.0.store(true, Ordering::Release);
        }
    }

    type State = Runtime<View, Listener>;

    #[test]
    fn foreign_stage_and_stale_view_never_swap_tls_or_retire_listeners() {
        let listener = Arc::new(Listener::default());
        let state = State::new(View::new(10, 1)).with_reality(HashMap::from([(
            "old".into(),
            ([1; 32], listener.clone()),
        )]));
        let first = state.snapshot().unwrap();
        let foreign = View::new(10, 1);
        assert_eq!(
            state.commit_tls_rotation(
                &first,
                1,
                first.rebase(Arc::new(11)),
                foreign.stage(1),
                || panic!("foreign swap"),
            ),
            Err(LiveAuthError::ForeignStage)
        );
        assert!(state.still_current(&first, 1));
        assert_eq!(
            state.commit_tls_rotation(
                &first,
                1,
                first.rebase(Arc::new(11)),
                first.stage(1),
                || {},
            ),
            Ok(2)
        );
        let current = state.snapshot().unwrap();
        assert_eq!(
            state.commit_tls_rotation(
                &first,
                2,
                first.rebase(Arc::new(12)),
                first.stage(2),
                || panic!("stale swap"),
            ),
            Err(LiveAuthError::StaleRevision)
        );
        assert_eq!(
            state.commit_restart_with_reality(&current, 2, View::new(12, 2), HashMap::new()),
            Err(LiveAuthError::StaleRevision)
        );
        assert_eq!(listener.status(), Some(true));
        assert!(!current.auth.closed.load(Ordering::Acquire));
        assert_eq!(
            state.commit_restart_with_reality(&current, 2, View::new(12, 3), HashMap::new()),
            Ok(())
        );
        assert!(current.auth.closed.load(Ordering::Acquire));
        assert_eq!(listener.status(), Some(false));
        assert_eq!(state.reality_status("old", [1; 32]), None);
        let successor = state.snapshot().unwrap();
        assert!(state.still_current(&successor, 3));
        assert_eq!(*successor.document, 12);
    }

    #[test]
    fn quota_and_partial_layout_transactions_keep_live_debt_and_exact_ownership() {
        let removed = Arc::new(Listener::default());
        let retained = Arc::new(Listener::default());
        let added = Arc::new(Listener::default());
        let state = State::new(View::new(10, 1)).with_reality(HashMap::from([
            ("remove".into(), ([1; 32], removed.clone())),
            ("keep".into(), ([2; 32], retained.clone())),
        ]));
        let before = state.snapshot().unwrap();
        let ledger = Ledger::new(before.limits, ["alice"].into_iter());
        let first = ledger.acquire_session_checked("alice", || true).unwrap();
        let second = ledger.acquire_session_checked("alice", || true).unwrap();
        let mut next = before.rebase(Arc::new(11));
        next.limits = Limits {
            per_user: 1,
            total: 1,
        };
        assert_eq!(
            state.commit_quota(&before, 1, next, before.stage(1), &ledger),
            Ok(2)
        );
        drop(first);
        assert!(ledger.acquire_session_checked("alice", || true).is_none());
        drop(second);
        assert!(ledger.acquire_session_checked("alice", || true).is_some());
        let current = state.snapshot().unwrap();
        let remove = HashSet::from(["remove".to_owned()]);
        assert_eq!(
            state.commit_partial_layout(
                &current,
                2,
                current.rebase(Arc::new(12)),
                current.stage(2),
                &remove,
                HashMap::from([("keep".into(), ([3; 32], added.clone()))]),
            ),
            Err(LiveAuthError::RequiresRestart)
        );
        assert!(state.still_current(&current, 2));
        assert_eq!(removed.status(), Some(true));
        assert_eq!(
            state.commit_partial_layout(
                &current,
                2,
                current.rebase(Arc::new(12)),
                current.stage(2),
                &remove,
                HashMap::from([("new".into(), ([3; 32], added.clone()))]),
            ),
            Ok(3)
        );
        assert_eq!(removed.status(), Some(false));
        assert_eq!(retained.status(), Some(true));
        assert_eq!(state.reality_status("keep", [2; 32]), Some(Some(true)));
        assert_eq!(state.reality_status("new", [3; 32]), Some(Some(true)));
        assert_eq!(state.reality_status("remove", [1; 32]), None);
    }

    #[test]
    fn exact_auth_rollback_is_single_use_and_failed_durable_commit_preserves_slot() {
        let state = State::new(View::new(10, 1));
        let first = state.snapshot().unwrap();
        assert_eq!(
            state.commit_auth(
                &first,
                true,
                || first.publish(first.stage(1)),
                || first.rebase(Arc::new(11)),
            ),
            Ok(2)
        );
        let current = state.snapshot().unwrap();
        let candidate = state.auth_rollback_candidate(&current, 2).unwrap();
        assert!(Arc::ptr_eq(&candidate, &first.document));
        assert_eq!(
            state.commit_geodata(&current, 2, Arc::new(current.rebase(Arc::new(12))), || {
                Err(LiveAuthError::Unavailable)
            }),
            Err(LiveAuthError::Unavailable)
        );
        assert!(state.still_current(&current, 2));
        assert!(state.auth_rollback_status().is_some());
        assert_eq!(
            state.commit_auth_rollback(
                &current,
                &Arc::new(*candidate),
                2,
                || panic!("foreign rollback document"),
                || panic!("foreign rebase"),
            ),
            Err(LiveAuthError::StaleRevision)
        );
        assert_eq!(
            state.commit_auth_rollback(
                &current,
                &candidate,
                2,
                || current.publish(current.stage(2)),
                || current.rebase(candidate.clone()),
            ),
            Ok(3)
        );
        assert!(state.auth_rollback_status().is_none());
        assert_eq!(*state.snapshot().unwrap().document, 10);
        assert_eq!(
            state.commit_auth_rollback(
                &current,
                &candidate,
                2,
                || panic!("replayed rollback"),
                || panic!("replayed rebase"),
            ),
            Err(LiveAuthError::StaleRevision)
        );
    }

    #[test]
    fn root_replacement_checks_manifest_and_clears_obsolete_auth_rollback() {
        let state = State::new(View::new(10, 1)).with_reality(HashMap::from([(
            "inbound".into(),
            ([1; 32], Arc::new(Listener::default())),
        )]));
        let first = state.snapshot().unwrap();
        state
            .commit_auth(
                &first,
                true,
                || first.publish(first.stage(1)),
                || first.rebase(Arc::new(11)),
            )
            .unwrap();
        let current = state.snapshot().unwrap();
        assert_eq!(
            state.commit_reality_replacement(
                &current,
                2,
                current.rebase(Arc::new(12)),
                current.stage(2),
                ("inbound", [9; 32], [2; 32]),
                || panic!("wrong manifest"),
            ),
            Err(LiveAuthError::StaleRevision)
        );
        assert!(state.auth_rollback_status().is_some());
        assert_eq!(
            state.commit_reality_replacement(
                &current,
                2,
                current.rebase(Arc::new(12)),
                current.stage(2),
                ("inbound", [1; 32], [2; 32]),
                || {},
            ),
            Ok(3)
        );
        assert!(state.auth_rollback_status().is_none());
        assert_eq!(state.reality_status("inbound", [1; 32]), None);
        assert_eq!(state.reality_status("inbound", [2; 32]), Some(Some(true)));
    }

    #[test]
    fn rollback_advertisement_expires_and_is_revision_bound() {
        let state = State::new(View::new(10, 1));
        let now = Instant::now();
        state.set_restart_rollback(Some((
            1,
            now + Duration::from_secs(60),
            now + Duration::from_secs(300),
        )));
        assert!(state.restart_rollback_status().is_none());
        state.set_restart_rollback(Some((1, now, now + Duration::from_secs(300))));
        let (revision, remaining) = state.restart_rollback_status().unwrap();
        assert_eq!(revision, 1);
        assert!((1..=300).contains(&remaining));
        let first = state.snapshot().unwrap();
        state
            .commit_auth(
                &first,
                false,
                || first.publish(first.stage(1)),
                || first.rebase(Arc::new(11)),
            )
            .unwrap();
        assert!(state.restart_rollback_status().is_none());
        state.set_rollback_until(Some(now - Duration::from_secs(1)));
        assert!(state.rollback_status().is_none());
    }
}
