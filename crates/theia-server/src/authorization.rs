//! Single immutable authorization publication, with owner-bound staged CAS.
//! The product owns candidate validation and snapshot contents. Preparation
//! runs outside the writer lock; only a bounded durable CAS may run inside it.
use crate::error::LiveAuthError;
use std::sync::{Arc, RwLock};
use tokio::sync::Notify;

pub trait Revisioned {
    fn revision(&self) -> u64;
}

pub struct Cell<S> {
    current: RwLock<Arc<S>>,
    changed: Notify,
}

/// A move-only prepared publication. Neither the owner nor the expected
/// revision can be replaced by the caller.
pub struct Stage<S> {
    owner: Arc<Cell<S>>,
    expected_revision: u64,
    snapshot: Arc<S>,
}

impl<S: Revisioned> Cell<S> {
    pub fn new(initial: S) -> Arc<Self> {
        Arc::new(Self {
            current: RwLock::new(Arc::new(initial)),
            changed: Notify::new(),
        })
    }

    pub fn load(&self) -> Result<Arc<S>, LiveAuthError> {
        self.current
            .read()
            .map(|guard| Arc::clone(&guard))
            .map_err(|_| LiveAuthError::Unavailable)
    }

    pub fn revision(&self) -> Result<u64, LiveAuthError> {
        Ok(self.load()?.revision())
    }

    pub fn prepare(
        self: &Arc<Self>,
        expected: u64,
        build: impl FnOnce(u64, &S) -> Result<S, LiveAuthError>,
    ) -> Result<Stage<S>, LiveAuthError> {
        let previous = self.load()?;
        if previous.revision() != expected {
            return Err(LiveAuthError::StaleRevision);
        }
        let next = expected
            .checked_add(1)
            .ok_or(LiveAuthError::RevisionExhausted)?;
        let snapshot = build(next, previous.as_ref())?;
        if snapshot.revision() != next {
            return Err(LiveAuthError::InvalidCandidate);
        }
        Ok(Stage {
            owner: self.clone(),
            expected_revision: expected,
            snapshot: Arc::new(snapshot),
        })
    }

    pub fn publish_with(
        self: &Arc<Self>,
        stage: Stage<S>,
        persist: impl FnOnce() -> Result<(), LiveAuthError>,
    ) -> Result<u64, LiveAuthError> {
        if !Arc::ptr_eq(self, &stage.owner) {
            return Err(LiveAuthError::ForeignStage);
        }
        let mut guard = self
            .current
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        if guard.revision() != stage.expected_revision {
            return Err(LiveAuthError::StaleRevision);
        }
        let revision = stage.snapshot.revision();
        persist()?;
        *guard = stage.snapshot;
        drop(guard);
        self.changed.notify_waiters();
        Ok(revision)
    }

    /// Retiring a listener generation closes new admission without incrementing
    /// its revision or replacing routing publications held by existing permits.
    /// The caller is the existing generation supervisor; the projection must
    /// retain the old revision.
    pub fn retire_admission(&self, close: impl FnOnce(&S) -> S) -> Result<(), LiveAuthError> {
        let mut guard = self
            .current
            .write()
            .map_err(|_| LiveAuthError::Unavailable)?;
        let closed = close(guard.as_ref());
        if closed.revision() != guard.revision() {
            return Err(LiveAuthError::InvalidCandidate);
        }
        *guard = Arc::new(closed);
        drop(guard);
        self.changed.notify_waiters();
        Ok(())
    }

    /// Register before checking the exact publication to avoid lost wakeups.
    /// The periodic check also observes independent identity gate changes.
    pub async fn wait_invalid(&self, current: impl Fn() -> bool) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if !current() {
                return;
            }
            tokio::select! {
                _ = &mut changed => {},
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {},
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Barrier, time::Duration};

    struct Snapshot {
        revision: u64,
        enabled: bool,
    }

    impl Revisioned for Snapshot {
        fn revision(&self) -> u64 {
            self.revision
        }
    }

    fn cell(revision: u64) -> Arc<Cell<Snapshot>> {
        Cell::new(Snapshot {
            revision,
            enabled: true,
        })
    }

    fn disabled(revision: u64, _: &Snapshot) -> Result<Snapshot, LiveAuthError> {
        Ok(Snapshot {
            revision,
            enabled: false,
        })
    }

    #[test]
    fn foreign_and_stale_stages_never_call_persistence() {
        let live = cell(1);
        let other = cell(1);
        let foreign = other.prepare(1, disabled).unwrap();
        assert_eq!(
            live.publish_with(foreign, || panic!("foreign persistence")),
            Err(LiveAuthError::ForeignStage)
        );
        let staged = live.prepare(1, disabled).unwrap();
        let stale = live.prepare(1, disabled).unwrap();
        assert!(live.load().unwrap().enabled);
        assert_eq!(live.publish_with(staged, || Ok(())), Ok(2));
        assert_eq!(
            live.publish_with(stale, || panic!("stale persistence")),
            Err(LiveAuthError::StaleRevision)
        );
        assert!(!live.load().unwrap().enabled);
    }

    #[test]
    fn persistence_failure_and_discard_leave_exact_snapshot_untouched() {
        let live = cell(1);
        let before = live.load().unwrap();
        drop(live.prepare(1, disabled).unwrap());
        let stage = live.prepare(1, disabled).unwrap();
        assert_eq!(
            live.publish_with(stage, || Err(LiveAuthError::Unavailable)),
            Err(LiveAuthError::Unavailable)
        );
        assert!(Arc::ptr_eq(&before, &live.load().unwrap()));
        assert_eq!(live.revision(), Ok(1));
    }

    #[test]
    fn competing_publications_have_one_winner() {
        let live = cell(1);
        let barrier = Arc::new(Barrier::new(3));
        let workers: Vec<_> = (0..2)
            .map(|_| {
                let live = live.clone();
                let barrier = barrier.clone();
                let stage = live.prepare(1, disabled).unwrap();
                std::thread::spawn(move || {
                    barrier.wait();
                    live.publish_with(stage, || Ok(()))
                })
            })
            .collect();
        barrier.wait();
        let outcomes: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        assert_eq!(outcomes.iter().filter(|r| **r == Ok(2)).count(), 1);
        assert_eq!(
            outcomes
                .iter()
                .filter(|r| **r == Err(LiveAuthError::StaleRevision))
                .count(),
            1
        );
        assert_eq!(live.revision(), Ok(2));
    }

    #[test]
    fn revision_exhaustion_and_invalid_preparation_fail_closed() {
        let live = cell(u64::MAX);
        assert!(matches!(
            live.prepare(u64::MAX, |_, _| panic!("exhausted preparation")),
            Err(LiveAuthError::RevisionExhausted)
        ));
        let live = cell(1);
        assert!(matches!(
            live.prepare(1, |_, previous| disabled(1, previous)),
            Err(LiveAuthError::InvalidCandidate)
        ));
        assert_eq!(live.revision(), Ok(1));
    }

    #[tokio::test(start_paused = true)]
    async fn publication_and_retirement_wake_exact_snapshot_observers() {
        let live = cell(1);
        let before = live.load().unwrap();
        let waiting = live.clone();
        let observed = before.clone();
        let worker = tokio::spawn(async move {
            waiting
                .wait_invalid(|| Arc::ptr_eq(&observed, &waiting.load().unwrap()))
                .await;
        });
        tokio::task::yield_now().await;
        live.publish_with(live.prepare(1, disabled).unwrap(), || Ok(()))
            .unwrap();
        tokio::time::timeout(Duration::from_millis(10), worker)
            .await
            .unwrap()
            .unwrap();
        let before = live.load().unwrap();
        let waiting = live.clone();
        let observed = before.clone();
        let worker = tokio::spawn(async move {
            waiting
                .wait_invalid(|| Arc::ptr_eq(&observed, &waiting.load().unwrap()))
                .await;
        });
        tokio::task::yield_now().await;
        live.retire_admission(|snapshot| Snapshot {
            revision: snapshot.revision,
            enabled: false,
        })
        .unwrap();
        tokio::time::timeout(Duration::from_millis(10), worker)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(live.revision(), Ok(2));
        assert!(!Arc::ptr_eq(&before, &live.load().unwrap()));
    }
}
