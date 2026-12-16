//! M4.2h: guarded swap of ONE live runtime view.
//!
//! The management endpoint stays owned by the same process and protected by
//! the same Unix permissions / Windows SID DACL across listener generations.
//! A short read/write lock is ONLY held during in-memory CAS publication;
//! PEM, network and expensive preparation never run under this lock. The
//! automatic DAT commit additionally performs a bounded guarded TOML write.
use crate::{
    config::ServerDocument,
    live_auth::{LiveAuthError, LiveAuthorization, StagedAuthorization},
    reload_preflight::ReloadPreflight,
};
use std::sync::Arc;
use theia_server::runtime_generation::{Carrier, GenerationView, Runtime};
use tokio::sync::oneshot;

pub(crate) struct View {
    pub(crate) document: Arc<ServerDocument>,
    pub(crate) inbounds: usize,
    pub(crate) preflight: Arc<ReloadPreflight>,
    pub(crate) live: Arc<LiveAuthorization>,
}

impl GenerationView for View {
    type Document = ServerDocument;
    type Authorization = StagedAuthorization;

    fn revision(&self) -> Result<u64, LiveAuthError> {
        self.live.revision()
    }

    fn publish(&self, authorization: StagedAuthorization) -> Result<u64, LiveAuthError> {
        self.live.publish(authorization)
    }

    fn close_new_admission(&self) -> Result<(), LiveAuthError> {
        self.live.close_new_admission()
    }

    fn document(&self) -> &Arc<ServerDocument> {
        &self.document
    }

    fn quota_limits(&self) -> theia_server::quota::Limits {
        crate::quota::limits(&self.document.server.policy)
    }
}

impl Carrier for crate::reality_live::Live {
    type Status = crate::reality_generation::Status;

    fn status(&self) -> Option<Self::Status> {
        crate::reality_live::Live::status(self)
    }

    fn retire(&self) {
        crate::reality_live::Live::retire(self);
    }
}

pub(crate) type RealityMap =
    theia_server::runtime_generation::RealityMap<crate::reality_live::Live>;

pub(crate) struct State {
    generation: Runtime<View, crate::reality_live::Live>,
    reality_ledger: Option<Arc<crate::quota::Ledger>>,
}

// Product composition keeps preparation/validation methods here; the runtime
// owns all publication locks and transaction methods.
impl std::ops::Deref for State {
    type Target = Runtime<View, crate::reality_live::Live>;

    fn deref(&self) -> &Self::Target {
        &self.generation
    }
}

pub(crate) struct GeodataStage {
    previous: Arc<View>,
    next: Arc<View>,
    expected: u64,
    source: Vec<u8>,
    auth: StagedAuthorization,
    path: std::path::PathBuf,
}

impl State {
    pub(crate) fn new(initial: View) -> Self {
        Self {
            generation: Runtime::new(initial),
            reality_ledger: None,
        }
    }

    pub(crate) fn with_reality(mut self, entries: RealityMap) -> Self {
        self.generation = self.generation.with_reality(entries);
        self
    }

    pub(crate) fn with_reality_ledger(mut self, ledger: Arc<crate::quota::Ledger>) -> Self {
        self.reality_ledger = Some(ledger);
        self
    }
    pub(crate) fn has_reality_ledger(&self) -> bool {
        self.reality_ledger.is_some()
    }
    pub(crate) fn apply_reality_quota(
        &self,
        previous: &Arc<View>,
        expected: u64,
        candidate: &ServerDocument,
    ) -> Result<u64, LiveAuthError> {
        let ledger = self
            .reality_ledger
            .as_ref()
            .ok_or(LiveAuthError::Unavailable)?;
        if !crate::restart_guard::quota_only(previous.document.as_ref(), candidate) {
            return Err(LiveAuthError::RequiresRestart);
        }
        let (live, stage) = previous.live.prepare_tls_rebase(candidate, expected)?;
        let next = View {
            document: Arc::new(candidate.clone()),
            inbounds: previous.inbounds,
            preflight: Arc::new(previous.preflight.rebased(candidate.clone())),
            live: Arc::new(live),
        };
        self.commit_quota(previous, expected, next, stage, ledger)
    }
    /// Validate and stage the product document before entering the runtime CAS.
    pub(crate) fn apply_auth(
        &self,
        view: &Arc<View>,
        candidate: &ServerDocument,
        expected: u64,
    ) -> Result<u64, LiveAuthError> {
        let stage = self.stage_managed_auth(view, candidate, expected)?;
        let retain_rollback = view.document.server.policy.routing
            == candidate.server.policy.routing
            && view
                .document
                .server
                .inbounds
                .iter()
                .any(|i| i.reality.is_some());
        self.generation.commit_auth(
            view,
            retain_rollback,
            || self.publish_managed_auth(view, candidate, stage),
            || View {
                document: Arc::new(candidate.clone()),
                inbounds: view.inbounds,
                preflight: Arc::new(view.preflight.rebased(candidate.clone())),
                live: Arc::new(view.live.with_new_baseline(candidate.clone())),
            },
        )
    }

    /// Only replace the dataset manifest and increment its policy revision.
    /// Never overwrite a pending editor change, roll back a dataset release,
    /// or install a partially prepared policy. An uncertain disk write is
    /// reported as failure; a subsequent explicit Apply/restart reconciles it.
    pub(crate) fn prepare_geodata(
        &self,
        view: &Arc<View>,
        path: &std::path::Path,
        manifest: crate::routing::geodata::Manifest,
    ) -> Result<Option<GeodataStage>, LiveAuthError> {
        use crate::config::{self, Config};
        let old = view
            .document
            .server
            .policy
            .routing
            .as_ref()
            .ok_or(LiveAuthError::InvalidCandidate)?;
        let pinned = old
            .datasets
            .as_ref()
            .ok_or(LiveAuthError::InvalidCandidate)?;
        if manifest == *pinned {
            return Ok(None);
        }
        if manifest.release <= pinned.release {
            return Err(LiveAuthError::InvalidCandidate);
        }
        let mut candidate = view.document.as_ref().clone();
        let next = candidate
            .server
            .policy
            .routing
            .as_mut()
            .ok_or(LiveAuthError::InvalidCandidate)?;
        next.revision = next
            .revision
            .checked_add(1)
            .ok_or(LiveAuthError::RevisionExhausted)?;
        next.datasets = Some(manifest);
        let expected = view.live.revision()?;
        let source = config::editor_bytes(path).map_err(|_| LiveAuthError::Unavailable)?;
        let parsed = config::parse(
            std::str::from_utf8(&source).map_err(|_| LiveAuthError::InvalidCandidate)?,
        )
        .map_err(|_| LiveAuthError::InvalidCandidate)?;
        if parsed != Config::Server(view.document.as_ref().clone()) {
            return Err(LiveAuthError::StaleRevision);
        }
        let stage = self.stage_managed_auth(view, &candidate, expected)?;
        let next_view = Arc::new(View {
            document: Arc::new(candidate.clone()),
            inbounds: view.inbounds,
            preflight: Arc::new(view.preflight.rebased(candidate.clone())),
            live: Arc::new(view.live.with_new_baseline(candidate.clone())),
        });
        Ok(Some(GeodataStage {
            previous: view.clone(),
            next: next_view,
            expected,
            source,
            auth: stage,
            path: path.to_owned(),
        }))
    }

    // Only the supervised async task calls this method. The cancellable
    // blocking preparation never writes the server configuration.
    pub(crate) fn activate_geodata(&self, stage: GeodataStage) -> Result<(), LiveAuthError> {
        use crate::config::{self, Config};
        let GeodataStage {
            previous: view,
            next: next_view,
            expected,
            source,
            auth,
            path,
        } = stage;
        self.generation
            .commit_geodata(&view, expected, next_view.clone(), || {
                // Publish only after the exact-byte disk CAS succeeds.
                view.live.publish_with(auth, || {
                    config::guarded_write(
                        &path,
                        &Config::Server(next_view.document.as_ref().clone()),
                        &source,
                    )
                    .map(|_| ())
                    .map_err(|_| LiveAuthError::Unavailable)
                })
            })
    }

    fn stage_managed_auth(
        &self,
        view: &Arc<View>,
        candidate: &ServerDocument,
        expected: u64,
    ) -> Result<StagedAuthorization, LiveAuthError> {
        if self.reality_ledger.is_some() {
            crate::reload_preflight::assess_managed_reload(&view.document, candidate)
                .map_err(|_| LiveAuthError::RequiresRestart)?;
            view.live
                .prepare_tls_rebase(candidate, expected)
                .map(|(_, stage)| stage)
        } else {
            view.live.stage(candidate, expected)
        }
    }

    // Caller owns the runtime writer lock; all routing data was prepared outside it.
    fn publish_managed_auth(
        &self,
        view: &Arc<View>,
        candidate: &ServerDocument,
        stage: StagedAuthorization,
    ) -> Result<u64, LiveAuthError> {
        if let Some(ledger) = &self.reality_ledger {
            let roster = ledger
                .prepare_roster(candidate.server.users.iter().map(|user| user.id.as_str()))
                .map_err(|_| LiveAuthError::Unavailable)?;
            let revision = view.live.publish(stage)?;
            roster.commit();
            Ok(revision)
        } else {
            view.live.publish(stage)
        }
    }

    /// One-shot rollback is a NEW auth revision; saved TOML is untouched.
    pub(crate) fn rollback_auth(
        &self,
        view: &Arc<View>,
        candidate: &Arc<ServerDocument>,
        expected: u64,
    ) -> Result<u64, LiveAuthError> {
        let stage = self.stage_managed_auth(view, candidate, expected)?;
        self.generation.commit_auth_rollback(
            view,
            candidate,
            expected,
            || self.publish_managed_auth(view, candidate, stage),
            || View {
                document: candidate.clone(),
                inbounds: view.inbounds,
                preflight: Arc::new(view.preflight.rebased(candidate.as_ref().clone())),
                live: Arc::new(view.live.with_new_baseline(candidate.as_ref().clone())),
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn commit_restart(
        &self,
        previous: &Arc<View>,
        expected: u64,
        next: View,
    ) -> Result<(), LiveAuthError> {
        self.commit_restart_with_reality(previous, expected, next, RealityMap::new())
    }
}

/// The request contains an owned, validated, content-bound document. No
/// restart work runs on a blocking IPC thread after that handler is cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChangeKind {
    Restart,
    Quota,
    Rollback,
    StructuralRollback,
}

pub(crate) struct RestartRequest {
    pub(crate) kind: ChangeKind,
    pub(crate) previous: Arc<View>,
    pub(crate) expected_revision: u64,
    pub(crate) candidate: ServerDocument,
    /// The one verified candidate PEM snapshot, required for any restart.
    /// Quota-only requests carry None and never touch TLS identities.
    pub(crate) material: Option<crate::server::CapturedTls>,
    pub(crate) complete: oneshot::Sender<Result<u64, ()>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn reality_auth_rollback_is_single_use_and_monotonic() {
        let source = include_str!("../../../examples/server.toml")
            .replace("REPLACE_WITH_64_LOWERCASE_HEX", &"a".repeat(64));
        let crate::config::Config::Server(mut doc) = crate::config::parse(&source).unwrap() else {
            panic!()
        };
        let inbound = &mut doc.server.inbounds[0];
        inbound.security_mode = crate::security_profile::SecurityMode::SmartReality;
        inbound.path_prefix = None;
        inbound.tls_cert.clear();
        inbound.tls_key.clear();
        let base = std::env::temp_dir();
        inbound.reality = Some(crate::config::RealityBinding {
            health_store: base.join("health").to_string_lossy().into_owned(),
            bundle: base.join("bundle").to_string_lossy().into_owned(),
            initial_health_sha256: [1; 32],
            identity_sha256: [2; 32],
            manifest_sha256: [3; 32],
        });
        let live = Arc::new(LiveAuthorization::new(doc.clone()).unwrap());
        let state = State::new(View {
            document: Arc::new(doc.clone()),
            inbounds: 1,
            preflight: Arc::new(ReloadPreflight::new(
                base.join("server.toml"),
                doc.clone(),
                Vec::new(),
            )),
            live,
        });
        let original = state.snapshot().unwrap();
        let mut updated = doc.clone();
        updated.server.users[0].disabled = true;
        assert_eq!(state.apply_auth(&original, &updated, 1), Ok(2));
        let current = state.snapshot().unwrap();
        assert_eq!(state.auth_rollback_status().unwrap().0, 2);
        assert!(state.auth_rollback_candidate(&current, 1).is_none());
        let previous = state.auth_rollback_candidate(&current, 2).unwrap();
        assert_eq!(state.rollback_auth(&current, &previous, 2), Ok(3));
        assert!(state.auth_rollback_status().is_none());
        assert_eq!(state.snapshot().unwrap().document.as_ref(), &doc);
        assert!(state.rollback_auth(&current, &previous, 2).is_err());
    }

    #[test]
    fn managed_roster_apply_rejects_stale_and_keeps_deleted_id_occupancy() {
        let source = include_str!("../../../examples/server.toml")
            .replace("REPLACE_WITH_64_LOWERCASE_HEX", &"a".repeat(64));
        let crate::config::Config::Server(mut doc) = crate::config::parse(&source).unwrap() else {
            panic!()
        };
        doc.server.policy.max_connections_per_user = 1;
        let user = doc.server.users[0].clone();
        let mut other = user.clone();
        other.id = "new-device".into();
        other.token_sha256 = "b".repeat(64);
        doc.server.users.push(other.clone());
        doc.server.inbounds[0]
            .allowed_user_ids
            .push(other.id.clone());
        let ledger = crate::quota::new(&doc.server.policy, &doc.server.users);
        let live = Arc::new(LiveAuthorization::new(doc.clone()).unwrap());
        let state = State::new(View {
            document: Arc::new(doc.clone()),
            inbounds: doc.server.inbounds.len(),
            preflight: Arc::new(ReloadPreflight::new(
                std::env::temp_dir().join("unused.toml"),
                doc.clone(),
                Vec::new(),
            )),
            live,
        })
        .with_reality_ledger(ledger.clone());
        let held = ledger.acquire_session_checked(&user.id, || true).unwrap();
        let original = state.snapshot().unwrap();
        let mut removed = doc.clone();
        removed.server.users.retain(|u| u.id != user.id);
        for inbound in &mut removed.server.inbounds {
            inbound.allowed_user_ids.retain(|id| id != &user.id);
        }
        assert_eq!(state.apply_auth(&original, &removed, 1), Ok(2));
        assert!(ledger.acquire_session_checked(&user.id, || true).is_none());
        assert!(state.apply_auth(&original, &doc, 1).is_err());
        let current = state.snapshot().unwrap();
        assert_eq!(state.apply_auth(&current, &doc, 2), Ok(3));
        assert!(ledger.acquire_session_checked(&user.id, || true).is_none());
        drop(held);
        assert!(ledger.acquire_session_checked(&user.id, || true).is_some());
        let mut invalid = doc.clone();
        invalid.server.inbounds[0].tls_cert = "file:replacement.pem".into();
        let current = state.snapshot().unwrap();
        assert!(state.apply_auth(&current, &invalid, 3).is_err());
        assert_eq!(state.snapshot().unwrap().live.revision(), Ok(3));
    }

    #[test]
    fn rollback_readiness_is_bounded_and_never_exposes_secret_material() {
        let source = include_str!("../../../examples/server.toml")
            .replace("REPLACE_WITH_64_LOWERCASE_HEX", &"a".repeat(64));
        let crate::config::Config::Server(document) = crate::config::parse(&source).unwrap() else {
            panic!("server fixture");
        };
        let state = State::new(View {
            document: Arc::new(document.clone()),
            inbounds: document.server.inbounds.len(),
            preflight: Arc::new(ReloadPreflight::new(
                std::path::PathBuf::from("/nonexistent"),
                document.clone(),
                Vec::new(),
            )),
            live: Arc::new(LiveAuthorization::new(document).unwrap()),
        });
        assert!(state.rollback_status().is_none());
        state.set_rollback_until(Some(Instant::now() + std::time::Duration::from_secs(300)));
        let (revision, remaining) = state.rollback_status().unwrap();
        assert_eq!(revision, 1);
        assert!((1..=301).contains(&remaining));
        state.set_rollback_until(Some(Instant::now() - std::time::Duration::from_secs(1)));
        assert!(state.rollback_status().is_none());
        state.set_rollback_until(None);
        assert!(state.rollback_status().is_none());
    }

    #[test]
    fn auth_only_cas_updates_tls_rotation_baseline_and_rejects_old_generation() {
        let source = include_str!("../../../examples/server.toml")
            .replace("REPLACE_WITH_64_LOWERCASE_HEX", &"a".repeat(64));
        let crate::config::Config::Server(active) = crate::config::parse(&source).unwrap() else {
            panic!("server config fixture must parse");
        };
        let live = Arc::new(LiveAuthorization::new(active.clone()).unwrap());
        let preflight = Arc::new(ReloadPreflight::new(
            std::path::PathBuf::from("/nonexistent"),
            active.clone(),
            Vec::new(),
        ));
        let state = State::new(View {
            document: Arc::new(active.clone()),
            inbounds: active.server.inbounds.len(),
            preflight,
            live,
        });
        let old = state.snapshot().unwrap();
        let mut updated = active.clone();
        updated.server.users[0].token_sha256 = "b".repeat(64);
        assert_eq!(state.apply_auth(&old, &updated, 1), Ok(2));
        let current = state.snapshot().unwrap();
        assert_eq!(current.live.revision(), Ok(2));
        assert_eq!(current.document.as_ref(), &updated);
        assert!(!Arc::ptr_eq(&old, &current));
        assert!(matches!(
            state.apply_auth(&old, &updated, 2),
            Err(LiveAuthError::StaleRevision)
        ));
        let mut next_identity = updated.clone();
        next_identity.server.inbounds[0].tls_cert = "file:rotated-cert.pem".to_owned();
        assert!(
            crate::restart_guard::same_port_tls_only(&current.document, &next_identity),
            "TLS rotation after auth CAS must compare the newest auth user state"
        );
    }

    #[test]
    fn restart_rejects_foreign_and_stale_snapshots_without_any_publication() {
        let raw = include_str!("../../../examples/server.toml")
            .replace("REPLACE_WITH_64_LOWERCASE_HEX", &"a".repeat(64));
        let crate::config::Config::Server(active) = crate::config::parse(&raw).unwrap() else {
            panic!("example server config must be valid");
        };
        let a = Arc::new(LiveAuthorization::new(active.clone()).unwrap());
        let b = Arc::new(LiveAuthorization::new(active.clone()).unwrap());
        let preflight = || {
            Arc::new(ReloadPreflight::new(
                std::path::PathBuf::from("/nonexistent"),
                active.clone(),
                Vec::new(),
            ))
        };
        let state = State::new(View {
            document: Arc::new(active.clone()),
            inbounds: 1,
            preflight: preflight(),
            live: a.clone(),
        });
        let before = state.snapshot().unwrap();
        let invalid = View {
            document: Arc::new(active.clone()),
            inbounds: 1,
            preflight: preflight(),
            live: b.clone(),
        };
        assert!(state.commit_restart(&before, 2, invalid).is_err());
        assert_eq!(state.snapshot().unwrap().live.revision(), Ok(1));
        let foreign = Arc::new(View {
            document: Arc::new(active.clone()),
            inbounds: 1,
            preflight: preflight(),
            live: a,
        });
        let invalid = View {
            document: Arc::new(active.clone()),
            inbounds: 1,
            preflight: preflight(),
            live: b,
        };
        assert!(state.commit_restart(&foreign, 1, invalid).is_err());
        assert!(Arc::ptr_eq(&state.snapshot().unwrap(), &before));
    }

    #[test]
    fn quota_tls_and_restart_commits_publish_one_monotonic_generation() {
        let raw = include_str!("../../../examples/server.toml")
            .replace("REPLACE_WITH_64_LOWERCASE_HEX", &"a".repeat(64));
        let crate::config::Config::Server(active) = crate::config::parse(&raw).unwrap() else {
            panic!("server fixture");
        };
        let make_view = |doc: &ServerDocument, live: LiveAuthorization| View {
            document: Arc::new(doc.clone()),
            inbounds: doc.server.inbounds.len(),
            preflight: Arc::new(ReloadPreflight::new(
                std::path::PathBuf::from("/nonexistent"),
                doc.clone(),
                Vec::new(),
            )),
            live: Arc::new(live),
        };
        let state = State::new(make_view(
            &active,
            LiveAuthorization::new(active.clone()).unwrap(),
        ));
        let before = state.snapshot().unwrap();
        assert!(state.still_current(&before, 1));
        assert!(!state.still_current(&before, 2));
        let ledger = crate::quota::new(&active.server.policy, &active.server.users);
        let user = &active.server.users[0].id;
        let occupied = ledger.acquire_session_checked(user, || true).unwrap();
        let mut quota = active.clone();
        quota.server.policy.max_connections_per_user = 1;
        quota.server.policy.max_connections_total = 1;
        let (rebased, stage) = before.live.prepare_tls_rebase(&quota, 1).unwrap();
        assert_eq!(
            state.commit_quota(&before, 1, make_view(&quota, rebased), stage, &ledger),
            Ok(2)
        );
        assert!(ledger.acquire_session_checked(user, || true).is_none());
        drop(occupied);
        assert!(ledger.acquire_session_checked(user, || true).is_some());
        assert!(!state.still_current(&before, 1));
        let current = state.snapshot().unwrap();
        assert!(state.still_current(&current, 2));
        let mut rotation = quota.clone();
        rotation.server.inbounds[0].tls_cert = "file:/tmp/rotated-cert.pem".into();
        let (rebased, stage) = current.live.prepare_tls_rebase(&rotation, 2).unwrap();
        let called = std::cell::Cell::new(false);
        assert_eq!(
            state.commit_tls_rotation(&current, 2, make_view(&rotation, rebased), stage, || called
                .set(true)),
            Ok(3)
        );
        assert!(called.get());
        let rotated = state.snapshot().unwrap();
        assert_eq!(rotated.document.as_ref(), &rotation);
        assert!(state.still_current(&rotated, 3));
        let (rebased, stage) = rotated.live.prepare_tls_rebase(&rotation, 3).unwrap();
        assert_eq!(
            state.commit_tls_rotation(
                &current,
                2,
                make_view(&rotation, rebased),
                stage,
                || panic!("stale TLS swap")
            ),
            Err(LiveAuthError::StaleRevision)
        );
        let mut fresh = rotation.clone();
        fresh.server.inbounds[0].h2_listen = "127.0.0.1:39991".into();
        assert_eq!(
            state.commit_restart(
                &rotated,
                3,
                make_view(
                    &fresh,
                    LiveAuthorization::new_at_revision(fresh.clone(), 3).unwrap()
                )
            ),
            Err(LiveAuthError::StaleRevision)
        );
        state
            .commit_restart(
                &rotated,
                3,
                make_view(
                    &fresh,
                    LiveAuthorization::new_at_revision(fresh.clone(), 4).unwrap(),
                ),
            )
            .unwrap();
        let successor = state.snapshot().unwrap();
        assert!(state.still_current(&successor, 4));
        assert_eq!(successor.document.as_ref(), &fresh);
        assert!(!state.still_current(&rotated, 3));
        assert_eq!(rotated.live.revision(), Ok(3));
    }
}
