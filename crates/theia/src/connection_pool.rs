//! Bounded per-client, per-carrier pool of verified connections.
//! No global cache. A canceled or failed admission retires only its
//! connection; existing tunnels retain their own lease until completion.
use crate::client::ClientError;
use std::{
    future::Future,
    sync::{
        atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    sync::{watch, Mutex, Notify, OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

const MAX_CONNECTIONS: usize = 4;
const MAX_TUNNELS: usize = 16;
const MAX_PROFILE_CONNECTIONS: usize = 8;

pub(crate) fn profile_budget() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(MAX_PROFILE_CONNECTIONS))
}
// Own-TLS uses the fixed wire-v1 policy; REALITY derives its bounds
// from the verified descriptor of this immutable client generation.

#[derive(Clone, Copy)]
struct RotationPolicy {
    age_min: u64,
    age_max: u64,
    bytes_min: u64,
    bytes_max: u64,
}

impl Default for RotationPolicy {
    fn default() -> Self {
        Self {
            age_min: u64::from(crate::padding::OWN_TLS_ROTATION.lifetime_min_s),
            age_max: u64::from(crate::padding::OWN_TLS_ROTATION.lifetime_max_s),
            bytes_min: crate::padding::OWN_TLS_ROTATION.volume_min_bytes,
            bytes_max: crate::padding::OWN_TLS_ROTATION.volume_max_bytes,
        }
    }
}

// Inclusive, unbiased selection; reject bad ranges or failed entropy rather
// than silently overriding the verified policy. Bounded retries avoid a
// theoretical unbounded loop even if the random source is defective.
fn random_inclusive(min: u64, max: u64) -> Result<u64, ClientError> {
    use ring::rand::{SecureRandom, SystemRandom};
    if min == 0 || max < min {
        return Err(ClientError::Configuration);
    }
    if min == max {
        return Ok(min);
    }
    let span = max - min + 1;
    let threshold = span.wrapping_neg() % span;
    let rng = SystemRandom::new();
    for _ in 0..64 {
        let mut bytes = [0u8; 8];
        rng.fill(&mut bytes)
            .map_err(|_| ClientError::Configuration)?;
        let n = u64::from_ne_bytes(bytes);
        if n >= threshold {
            return Ok(min + n % span);
        }
    }
    Err(ClientError::Configuration)
}

impl RotationPolicy {
    fn sample(self) -> Result<(Duration, u64), ClientError> {
        Ok((
            Duration::from_secs(random_inclusive(self.age_min, self.age_max)?),
            random_inclusive(self.bytes_min, self.bytes_max)?,
        ))
    }
}

pub(crate) struct Pool<C> {
    entries: Arc<Mutex<Vec<Arc<Entry<C>>>>>,
    connections: Arc<Semaphore>,
    profile: Arc<Semaphore>,
    dial: Mutex<()>,
    policy: RotationPolicy,
    lifetime: watch::Sender<()>,
}
// The first retirement cause is authoritative. A local cancellation,
// scope change or rotation must never manufacture remote GOAWAY evidence.
#[repr(u8)]
enum Retirement {
    Active,
    Local,
    RemoteDrain,
}

struct Entry<C> {
    connection: C,
    route: Option<crate::network_scope::Scope>,
    deadline: Instant,
    byte_limit: u64,
    bytes: AtomicU64,
    active: AtomicUsize,
    next_id: AtomicUsize,
    retirement: AtomicU8,
    wake_cleanup: Arc<Notify>,
    _permit: OwnedSemaphorePermit,
    _profile_permit: OwnedSemaphorePermit,
}
impl<C> Entry<C> {
    fn accepting_new_streams(&self) -> bool {
        !self.retired()
            && Instant::now() < self.deadline
            && self.bytes.load(Ordering::Acquire) < self.byte_limit
    }

    fn retired(&self) -> bool {
        self.retirement.load(Ordering::Acquire) != Retirement::Active as u8
    }

    fn retire_as(&self, cause: Retirement) {
        if self
            .retirement
            .compare_exchange(
                Retirement::Active as u8,
                cause as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            self.wake_cleanup.notify_one();
        }
    }

    fn retire(&self) {
        self.retire_as(Retirement::Local);
    }
}
pub(crate) struct Lease<C> {
    entry: Arc<Entry<C>>,
    id: u32,
    admitted: bool,
}
impl<C> Lease<C> {
    pub(crate) fn connection(&self) -> &C {
        &self.entry.connection
    }
    pub(crate) fn id(&self) -> u32 {
        self.id
    }
    pub(crate) fn retire(&self) {
        self.entry.retire();
    }
    pub(crate) fn retire_graceful(&self) {
        self.entry.retire_as(Retirement::RemoteDrain);
    }
    pub(crate) fn gracefully_retired(&self) -> bool {
        self.entry.retirement.load(Ordering::Acquire) == Retirement::RemoteDrain as u8
    }
    pub(crate) fn accepting_new_streams(&self) -> bool {
        self.entry.accepting_new_streams()
    }
    pub(crate) fn admitted(&mut self) {
        self.admitted = true;
    }
    pub(crate) fn begin_open(&mut self) -> Result<(), ClientError> {
        // A prepared lease is not an OPEN commitment. Revalidate at the
        // final handoff, after any caller-side scope check. A retirement
        // published before this check cannot authorize a new target.
        if !self.entry.accepting_new_streams() {
            self.entry.retire();
            return Err(ClientError::Io);
        }
        self.admitted = false;
        Ok(())
    }
    pub(crate) fn shares_connection(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.entry, &other.entry)
    }

    /// Count successfully relayed DATA in both directions, shared by all
    /// leases. This is a rotation trigger, never a tunnel termination limit.
    pub(crate) fn record_data(&self, size: usize) {
        let increment = size as u64;
        let mut prior = self.entry.bytes.load(Ordering::Acquire);
        loop {
            match self.entry.bytes.compare_exchange_weak(
                prior,
                prior.saturating_add(increment),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(current) => prior = current,
            }
        }
        if prior.saturating_add(increment) >= self.entry.byte_limit {
            self.entry.retire();
        }
    }
}
impl<C> Drop for Lease<C> {
    fn drop(&mut self) {
        if !self.admitted {
            self.entry.retire();
        }
        self.entry.active.fetch_sub(1, Ordering::AcqRel);
    }
}
impl<C> Default for Pool<C> {
    fn default() -> Self {
        Self {
            entries: Arc::new(Mutex::new(Vec::new())),
            connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            profile: profile_budget(),
            dial: Mutex::new(()),
            policy: RotationPolicy::default(),
            lifetime: watch::channel(()).0,
        }
    }
}
impl<C: Send + Sync + 'static> Pool<C> {
    pub(crate) fn with_rotation(rotation: &crate::descriptor::Rotation) -> Self {
        Self {
            policy: RotationPolicy {
                age_min: u64::from(rotation.lifetime_min_s),
                age_max: u64::from(rotation.lifetime_max_s),
                bytes_min: rotation.volume_min_bytes,
                bytes_max: rotation.volume_max_bytes,
            },
            ..Self::default()
        }
    }

    /// Set before publishing the carrier. A generation never changes its
    /// own budget; live leases keep a profile permit across replacement.
    pub(crate) fn set_profile_budget(&mut self, budget: Arc<Semaphore>) {
        self.profile = budget;
    }

    pub(crate) fn profile_budget(&self) -> Arc<Semaphore> {
        self.profile.clone()
    }

    fn reuse(
        entries: &mut Vec<Arc<Entry<C>>>,
        route: Option<crate::network_scope::Scope>,
        reusable: bool,
        alive: &impl Fn(&C) -> bool,
    ) -> Option<Lease<C>> {
        entries.retain(|entry| {
            let retain = entry.route == route
                && entry.accepting_new_streams()
                && entry.next_id.load(Ordering::Acquire)
                    <= crate::split_http::MAX_PAIR_IDS as usize
                && alive(&entry.connection);
            if !retain {
                entry.retire();
            }
            retain
        });
        if !reusable || route.is_none() {
            return None;
        }
        for entry in entries.iter() {
            if entry.active.load(Ordering::Acquire) >= MAX_TUNNELS || !entry.accepting_new_streams()
            {
                continue;
            }
            // The same connection owns a single namespace for both XHTTP
            // modes. A stream-one admission burns an ID as well; no reuse
            // of a pair ID is possible even after cancellation or expiry.
            let id = entry.next_id.fetch_add(1, Ordering::AcqRel) as u32;
            entry.active.fetch_add(1, Ordering::AcqRel);
            // Retirement is also published outside the entries mutex by
            // existing leases. Recheck after reservation; burn the ID but
            // release the provisional active count if admission lost the race.
            if !alive(&entry.connection) || !entry.accepting_new_streams() {
                entry.retire();
                entry.active.fetch_sub(1, Ordering::AcqRel);
                continue;
            }
            return Some(Lease {
                entry: entry.clone(),
                id,
                admitted: false,
            });
        }
        None
    }

    /// Speculative transport-only warm-up. Never consume a stream on the
    /// wire, evict an active/idle entry for speculation, or bypass rotation.
    /// The caller checks scope again after acquisition.
    pub(crate) async fn warm(
        &self,
        route: Option<crate::network_scope::Scope>,
        alive: impl Fn(&C) -> bool,
        create: impl Future<Output = Result<C, ClientError>>,
        still_current: impl Fn() -> bool,
    ) -> Result<(), ClientError> {
        if route.is_none() || !still_current() {
            return Ok(());
        }
        {
            let Ok(entries) = self.entries.try_lock() else {
                return Ok(());
            };
            if entries.iter().any(|entry| {
                entry.route == route && entry.accepting_new_streams() && alive(&entry.connection)
            }) {
                return Ok(());
            }
        }
        // Acquire must still enforce all ordinary bounds. Do not warm if
        // another dial is in progress or permits are already exhausted.
        if self.dial.try_lock().is_err()
            || self.connections.available_permits() == 0
            || self.profile.available_permits() == 0
        {
            return Ok(());
        }
        let mut lease = self.acquire_inner(route, true, alive, create, true).await?;
        if !still_current() || !lease.accepting_new_streams() {
            lease.retire();
            return Err(ClientError::Io);
        }
        // This is a local pool retention flag only; no HTTP request or
        // HELLO/OPEN/bearer is generated by warm().
        lease.admitted();
        Ok(())
    }

    /// Demand-triggered pre-admission uses existing verified capacity only.
    /// Reserve one ordinary stream lease; never wait for or create a carrier.
    pub(crate) fn try_existing(
        &self,
        route: Option<crate::network_scope::Scope>,
        alive: impl Fn(&C) -> bool,
    ) -> Result<Lease<C>, ClientError> {
        if route.is_none() {
            return Err(ClientError::Io);
        }
        let mut entries = self
            .entries
            .try_lock()
            .map_err(|_| ClientError::Open(crate::protocol::ErrorCode::ResourceLimit))?;
        let mut lease = Self::reuse(&mut entries, route, true, &alive)
            .ok_or(ClientError::Open(crate::protocol::ErrorCode::ResourceLimit))?;
        // Canceling or expiring a speculative HTTP stream must not retire
        // its healthy carrier. Explicit GOAWAY still retires it.
        lease.admitted();
        Ok(lease)
    }

    pub(crate) async fn acquire(
        &self,
        route: Option<crate::network_scope::Scope>,
        reusable: bool,
        alive: impl Fn(&C) -> bool,
        create: impl Future<Output = Result<C, ClientError>>,
    ) -> Result<Lease<C>, ClientError> {
        self.acquire_inner(route, reusable, alive, create, false)
            .await
    }

    async fn acquire_inner(
        &self,
        route: Option<crate::network_scope::Scope>,
        reusable: bool,
        alive: impl Fn(&C) -> bool,
        create: impl Future<Output = Result<C, ClientError>>,
        speculative: bool,
    ) -> Result<Lease<C>, ClientError> {
        {
            let mut entries = self.entries.lock().await;
            if let Some(lease) = Self::reuse(&mut entries, route, reusable, &alive) {
                return Ok(lease);
            }
        }
        // Only connection creation is single-flight. A slow handshake
        // cannot hold the entries lock or block reuse/retirement of a
        // different already verified connection.
        let _dial = if speculative {
            self.dial
                .try_lock()
                .map_err(|_| ClientError::Open(crate::protocol::ErrorCode::ResourceLimit))?
        } else {
            self.dial.lock().await
        };
        let (permit, profile_permit) = {
            let mut entries = self.entries.lock().await;
            if let Some(lease) = Self::reuse(&mut entries, route, reusable, &alive) {
                return Ok(lease);
            }
            if !speculative
                && (self.connections.available_permits() == 0
                    || self.profile.available_permits() == 0)
            {
                if let Some(index) = entries
                    .iter()
                    .position(|entry| entry.active.load(Ordering::Acquire) == 0)
                {
                    entries.remove(index).retire();
                }
            }
            let limit = || ClientError::Open(crate::protocol::ErrorCode::ResourceLimit);
            let permit = self
                .connections
                .clone()
                .try_acquire_owned()
                .map_err(|_| limit())?;
            let profile_permit = self
                .profile
                .clone()
                .try_acquire_owned()
                .map_err(|_| limit())?;
            (permit, profile_permit)
        };
        let (age, byte_limit) = self.policy.sample()?;
        let connection = create.await?;
        // A freshly verified transport may already have terminated before
        // handoff. Do not retain it or leak either reservation.
        if !alive(&connection) {
            return Err(ClientError::Io);
        }
        let deadline = Instant::now()
            .checked_add(age)
            .ok_or(ClientError::Configuration)?;
        let entry = Arc::new(Entry {
            connection,
            route,
            deadline,
            byte_limit,
            bytes: AtomicU64::new(0),
            active: AtomicUsize::new(1),
            next_id: AtomicUsize::new(2),
            retirement: AtomicU8::new(Retirement::Active as u8),
            wake_cleanup: Arc::new(Notify::new()),
            _permit: permit,
            _profile_permit: profile_permit,
        });
        if reusable && route.is_some() {
            {
                let mut entries = self.entries.lock().await;
                // Lock acquisition is an await boundary after the handshake.
                // Recheck before publishing into the reusable pool, not just
                // before creating the Entry. Both permits remain RAII-owned.
                if !alive(&entry.connection) || !entry.accepting_new_streams() {
                    entry.retire();
                    return Err(ClientError::Io);
                }
                entries.push(entry.clone());
            }
            // No traffic is necessary to clean up an idle expired carrier.
            // Keep only weak references across the timer; dropping the
            // profile or evicting a connection cannot extend its lifetime.
            let weak_entries = Arc::downgrade(&self.entries);
            let weak_entry = Arc::downgrade(&entry);
            let wake_cleanup = entry.wake_cleanup.clone();
            let mut lifetime = self.lifetime.subscribe();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => {},
                    _ = wake_cleanup.notified() => {},
                    _ = lifetime.changed() => {},
                }
                // Acquire the entries lock before taking a strong reference to
                // the carrier. Otherwise eviction could race a cleanup task
                // holding the last Arc and falsely report exhausted capacity.
                if let Some(entries) = weak_entries.upgrade() {
                    let mut entries = entries.lock().await;
                    if let Some(expired) = weak_entry.upgrade() {
                        expired.retire();
                        entries.retain(|candidate| !Arc::ptr_eq(candidate, &expired));
                    }
                }
            });
        }
        Ok(Lease {
            entry,
            id: 1,
            admitted: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    #[tokio::test]
    async fn canceled_pre_admission_never_retires_healthy_carrier_or_dials() {
        let pool = Pool::default();
        let route = Some("127.0.0.1:0".parse().unwrap());
        assert!(pool.try_existing(route, |_: &u32| true).is_err());
        let mut current = pool
            .acquire(route, true, |_| true, async { Ok(7u32) })
            .await
            .unwrap();
        current.admitted();
        let speculative = pool.try_existing(route, |_| true).unwrap();
        assert!(speculative.shares_connection(&current));
        drop(speculative);
        assert!(current.accepting_new_streams());
        assert!(pool.try_existing(None, |_| true).is_err());
    }

    #[tokio::test]
    async fn speculative_warm_retains_verified_connection_without_stream_admission() {
        let pool = Pool::default();
        let route = Some("127.0.0.1:0".parse().unwrap());
        pool.warm(route, |_| true, async { Ok(7u32) }, || true)
            .await
            .unwrap();
        assert_eq!(pool.entries.lock().await.len(), 1);
        assert_eq!(
            pool.entries.lock().await[0].active.load(Ordering::Acquire),
            0
        );
        pool.warm(
            route,
            |_| true,
            async { panic!("warm already has a verified carrier") },
            || true,
        )
        .await
        .unwrap();
        let mut lease = pool
            .acquire(route, true, |_| true, async {
                panic!("warm carrier should be reused")
            })
            .await
            .unwrap();
        assert_eq!(*lease.connection(), 7);
        lease.admitted();
        assert_eq!(pool.connections.available_permits(), MAX_CONNECTIONS - 1);
        pool.warm(
            None,
            |_| true,
            async { panic!("unscoped warm must not dial") },
            || true,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn speculative_warm_never_keeps_stale_scope() {
        let pool = Pool::default();
        let route = Some("127.0.0.1:0".parse().unwrap());
        let live = AtomicBool::new(true);
        assert!(pool
            .warm(
                route,
                |_| true,
                async {
                    live.store(false, Ordering::Release);
                    Ok(7u32)
                },
                || live.load(Ordering::Acquire)
            )
            .await
            .is_err());
        assert!(pool.entries.lock().await.iter().all(|e| e.retired()));
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_releases_idle_connection_and_drains_live_lease() {
        let pool = Pool::default();
        let route = Some("127.0.0.1:0".parse().unwrap());
        let mut active = pool
            .acquire(route, true, |_| true, async { Ok(1) })
            .await
            .unwrap();
        active.admitted();
        let mut busy = Vec::new();
        for _ in 1..MAX_TUNNELS {
            let mut lease = pool
                .acquire(route, true, |_| true, async { Ok(1) })
                .await
                .unwrap();
            lease.admitted();
            busy.push(lease);
        }
        let mut idle = pool
            .acquire(route, true, |_| true, async { Ok(2) })
            .await
            .unwrap();
        assert!(!active.shares_connection(&idle));
        drop(busy);
        idle.admitted();
        drop(idle);
        tokio::task::yield_now().await;
        tokio::time::advance(
            Duration::from_secs(u64::from(crate::padding::OWN_TLS_ROTATION.lifetime_max_s))
                + Duration::from_millis(1),
        )
        .await;
        tokio::task::yield_now().await;
        assert!(pool.entries.lock().await.is_empty());
        assert_eq!(pool.connections.available_permits(), MAX_CONNECTIONS - 1);
        assert_eq!(*active.connection(), 1);
        let mut fresh = pool
            .acquire(route, true, |_| true, async { Ok(3) })
            .await
            .unwrap();
        fresh.admitted();
        assert_eq!(*fresh.connection(), 3);
        assert!(!active.shares_connection(&fresh));
        drop(active);
        assert_eq!(pool.connections.available_permits(), MAX_CONNECTIONS - 1);
    }

    #[test]
    fn rotation_ranges_are_bounded_and_invalid_ranges_fail_closed() {
        assert_eq!(random_inclusive(4, 4).unwrap(), 4);
        assert!(random_inclusive(0, 4).is_err());
        assert!(random_inclusive(5, 4).is_err());
        for _ in 0..64 {
            assert!((9..=13).contains(&random_inclusive(9, 13).unwrap()));
            assert!(random_inclusive(1, u64::MAX).unwrap() > 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn descriptor_volume_rotation_drains_shared_live_leases() {
        let pool = Pool::with_rotation(&crate::descriptor::Rotation {
            lifetime_min_s: 60,
            lifetime_max_s: 60,
            volume_min_bytes: 10,
            volume_max_bytes: 10,
        });
        let route = Some("127.0.0.1:0".parse().unwrap());
        let mut first = pool
            .acquire(route, true, |_| true, async { Ok(1) })
            .await
            .unwrap();
        first.admitted();
        let mut second = pool
            .acquire(route, true, |_| true, async { Ok(2) })
            .await
            .unwrap();
        second.admitted();
        assert!(first.shares_connection(&second));
        first.record_data(4);
        second.record_data(5);
        assert!(!first.entry.retired());
        first.record_data(1);
        assert!(first.entry.retired());
        second.record_data(usize::MAX);
        assert_eq!(first.entry.bytes.load(Ordering::Acquire), u64::MAX);
        let mut fresh = pool
            .acquire(route, true, |_| true, async { Ok(3) })
            .await
            .unwrap();
        fresh.admitted();
        assert!(!first.shares_connection(&fresh));
        assert_eq!(*first.connection(), 1);
        assert_eq!(*second.connection(), 1);
        assert_eq!(*fresh.connection(), 3);
        assert_eq!(pool.connections.available_permits(), MAX_CONNECTIONS - 2);
        drop(first);
        drop(second);
        assert_eq!(pool.connections.available_permits(), MAX_CONNECTIONS - 1);
        drop(fresh);
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert!(pool.entries.lock().await.is_empty());
    }

    #[tokio::test]
    async fn concurrent_retirement_during_reservation_releases_active_count() {
        let pool = Pool::default();
        let route = Some("127.0.0.1:0".parse().unwrap());
        let mut first = pool
            .acquire(route, true, |_| true, async { Ok(()) })
            .await
            .unwrap();
        first.admitted();
        let checks = std::cell::Cell::new(0);
        let mut entries = pool.entries.lock().await;
        assert!(Pool::reuse(&mut entries, first.entry.route, true, &|_| {
            let n = checks.get() + 1;
            checks.set(n);
            // Retire between the inventory pass and final admission.
            if n == 2 {
                first.retire();
            }
            true
        })
        .is_none());
        assert_eq!(checks.get(), 2);
        assert_eq!(first.entry.active.load(Ordering::Acquire), 1);
        assert!(!first.accepting_new_streams());
        assert_eq!(first.entry.next_id.load(Ordering::Acquire), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_entry_or_volume_crossing_during_reservation_releases_active_count() {
        for volume in [false, true] {
            let pool = Pool::default();
            let route = Some("127.0.0.1:0".parse().unwrap());
            let mut first = pool
                .acquire(route, true, |_| true, async { Ok(()) })
                .await
                .unwrap();
            first.admitted();
            let checks = std::cell::Cell::new(0);
            let mut entries = pool.entries.lock().await;
            // Publish a volume threshold before the retiring task runs.
            // Expiry is exercised separately below with a deterministic
            // already-expired entry and the shared admission predicate.
            if volume {
                assert!(Pool::reuse(&mut entries, route, true, &|_| {
                    let n = checks.get() + 1;
                    checks.set(n);
                    if n == 2 {
                        first
                            .entry
                            .bytes
                            .store(first.entry.byte_limit, Ordering::Release);
                    }
                    true
                })
                .is_none());
                assert_eq!(checks.get(), 2);
                assert_eq!(first.entry.next_id.load(Ordering::Acquire), 3);
            } else {
                tokio::time::advance(first.entry.deadline - Instant::now()).await;
                assert!(Pool::reuse(&mut entries, route, true, &|_| true).is_none());
            }
            assert_eq!(first.entry.active.load(Ordering::Acquire), 1);
            assert!(!first.accepting_new_streams());
        }
    }

    #[tokio::test]
    async fn retired_prepared_lease_cannot_begin_open_or_cut_admitted_tunnel() {
        let pool = Pool::default();
        let route = Some("127.0.0.1:0".parse().unwrap());
        let mut active = pool
            .acquire(route, true, |_| true, async { Ok(7u32) })
            .await
            .unwrap();
        active.admitted();
        let mut prepared = pool.try_existing(route, |_| true).unwrap();
        assert!(prepared.accepting_new_streams());
        assert!(active.shares_connection(&prepared));
        active.retire();
        assert_eq!(prepared.begin_open(), Err(ClientError::Io));
        drop(prepared);
        assert_eq!(active.entry.active.load(Ordering::Acquire), 1);
        assert_eq!(*active.connection(), 7);
        assert_eq!(pool.connections.available_permits(), MAX_CONNECTIONS - 1);
        assert_eq!(
            pool.profile.available_permits(),
            MAX_PROFILE_CONNECTIONS - 1
        );
    }

    #[tokio::test]
    async fn carrier_retired_while_waiting_to_publish_is_not_cached() {
        let pool = Pool::default();
        let route = Some("127.0.0.1:0".parse().unwrap());
        let alive = Arc::new(AtomicBool::new(true));
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let acquire = pool.acquire(
            route,
            true,
            |c: &Arc<AtomicBool>| c.load(Ordering::Acquire),
            async {
                entered_tx.send(()).unwrap();
                release_rx.await.unwrap();
                Ok(alive.clone())
            },
        );
        tokio::pin!(acquire);
        tokio::select! {
            _ = &mut acquire => panic!("unexpected completed dial"),
            result = entered_rx => result.unwrap(),
        }
        // Hold the publication lock when the verified transport returns.
        let entries = pool.entries.lock().await;
        release_tx.send(()).unwrap();
        assert!(
            std::future::poll_fn(|cx| {
                use std::{future::Future, task::Poll};
                Poll::Ready(acquire.as_mut().poll(cx).is_pending())
            })
            .await
        );
        alive.store(false, Ordering::Release);
        drop(entries);
        assert!(matches!(acquire.await, Err(ClientError::Io)));
        assert!(pool.entries.lock().await.is_empty());
        assert_eq!(pool.connections.available_permits(), MAX_CONNECTIONS);
        assert_eq!(pool.profile.available_permits(), MAX_PROFILE_CONNECTIONS);
    }

    #[tokio::test]
    async fn terminal_fresh_connection_releases_both_permits_without_publication() {
        let pool = Pool::default();
        let route = Some("127.0.0.1:0".parse().unwrap());
        assert!(matches!(
            pool.acquire(route, true, |alive| *alive, async { Ok(false) })
                .await,
            Err(ClientError::Io)
        ));
        assert!(pool.entries.lock().await.is_empty());
        assert_eq!(pool.connections.available_permits(), MAX_CONNECTIONS);
        assert_eq!(pool.profile.available_permits(), MAX_PROFILE_CONNECTIONS);
    }

    #[tokio::test]
    async fn goaway_or_failed_admission_retires_only_new_streams_and_keeps_live_leases() {
        let pool = Pool::default();
        let route = Some("127.0.0.1:0".parse().unwrap());
        let accepting = std::sync::Arc::new(AtomicBool::new(true));
        let mut first = pool
            .acquire(
                route,
                true,
                |c: &Arc<AtomicBool>| c.load(Ordering::Acquire),
                async { Ok(accepting.clone()) },
            )
            .await
            .unwrap();
        first.admitted();
        let pending = pool
            .acquire(route, true, |_| true, async { Ok(accepting.clone()) })
            .await
            .unwrap();
        assert!(first.shares_connection(&pending));
        // Model a carrier reporting GOAWAY while an admitted stream lives.
        // Failed or cancelled admission retires the connection, not leases.
        accepting.store(false, Ordering::Release);
        drop(pending);
        assert!(!first.accepting_new_streams());
        let mut next = pool
            .acquire(route, true, |c| c.load(Ordering::Acquire), async {
                Ok(Arc::new(AtomicBool::new(true)))
            })
            .await
            .unwrap();
        next.admitted();
        assert!(!first.shares_connection(&next));
        assert_eq!(pool.connections.available_permits(), MAX_CONNECTIONS - 2);
        drop(first);
        // Cleanup may still hold a transient Arc; acquire already removed
        // the retired entry, so yield before inspecting permit release.
        tokio::task::yield_now().await;
        assert_eq!(pool.connections.available_permits(), MAX_CONNECTIONS - 1);
    }

    #[tokio::test]
    async fn same_source_network_change_retires_pool_without_cutting_tunnels() {
        use crate::network_scope::Scope;
        let pool = Pool::default();
        let source = "127.0.0.1:0".parse().unwrap();
        let a = Some(Scope::fixture(source, 1));
        let b = Some(Scope::fixture(source, 2));
        let mut old = pool
            .acquire(a, true, |_| true, async { Ok(1) })
            .await
            .unwrap();
        old.admitted();
        let mut fresh = pool
            .acquire(b, true, |_| true, async { Ok(2) })
            .await
            .unwrap();
        fresh.admitted();
        assert!(old.entry.retired());
        assert_eq!(*old.connection(), 1);
        assert_eq!(*fresh.connection(), 2);
        assert!(!old.shares_connection(&fresh));
    }

    #[tokio::test]
    async fn profile_budget_is_shared_across_carriers_and_draining_generations() {
        let budget = profile_budget();
        let mut h2 = Pool::default();
        let mut h3 = Pool::default();
        let mut next = Pool::default();
        h2.set_profile_budget(budget.clone());
        h3.set_profile_budget(budget.clone());
        next.set_profile_budget(budget.clone());
        let mut leases = Vec::new();
        for pool in [&h2, &h3] {
            for _ in 0..MAX_CONNECTIONS {
                let mut lease = pool
                    .acquire(None, false, |_| true, async { Ok(7) })
                    .await
                    .unwrap();
                lease.admitted();
                leases.push(lease);
            }
        }
        assert_eq!(budget.available_permits(), 0);
        assert!(matches!(
            next.acquire(None, false, |_| true, async { Ok(8) }).await,
            Err(ClientError::Open(crate::protocol::ErrorCode::ResourceLimit))
        ));
        drop(h2);
        drop(h3);
        assert_eq!(budget.available_permits(), 0);
        drop(leases.pop());
        let fresh = next
            .acquire(None, false, |_| true, async { Ok(8) })
            .await
            .unwrap();
        assert_eq!(*fresh.connection(), 8);
    }

    #[tokio::test(start_paused = true)]
    async fn pair_namespace_exhaustion_rotates_without_reusing_ids() {
        let pool = Pool::default();
        let route = Some("127.0.0.1:0".parse().unwrap());
        let mut original = pool
            .acquire(route, true, |_| true, async { Ok(1) })
            .await
            .unwrap();
        original.admitted();
        for id in 2..=crate::split_http::MAX_PAIR_IDS {
            let mut lease = pool
                .acquire(route, true, |_| true, async { Ok(2) })
                .await
                .unwrap();
            assert_eq!(lease.id(), id);
            assert!(lease.shares_connection(&original));
            lease.admitted();
        }
        let mut replacement = pool
            .acquire(route, true, |_| true, async { Ok(3) })
            .await
            .unwrap();
        replacement.admitted();
        assert_eq!(replacement.id(), 1);
        assert!(!original.shares_connection(&replacement));
        assert!(!original.accepting_new_streams());
        assert_eq!(*original.connection(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn saturated_pool_releases_permits_after_cancellation_and_idle_eviction() {
        let pool = Pool::default();
        let route = Some("127.0.0.1:0".parse().unwrap());
        let mut leases = Vec::new();
        for _ in 0..MAX_CONNECTIONS * MAX_TUNNELS {
            let mut lease = pool
                .acquire(route, true, |_| true, async { Ok(1) })
                .await
                .unwrap();
            lease.admitted();
            leases.push(lease);
        }
        assert_eq!(pool.connections.available_permits(), 0);
        assert!(matches!(
            pool.acquire(route, true, |_| true, async { Ok(2) }).await,
            Err(ClientError::Open(crate::protocol::ErrorCode::ResourceLimit))
        ));
        // One freed stream slot is enough; no physical connection is replaced.
        let old = leases.pop().unwrap();
        let id = old.id();
        drop(old);
        let mut reused = pool
            .acquire(route, true, |_| true, async { Ok(3) })
            .await
            .unwrap();
        assert_eq!(*reused.connection(), 1);
        assert!(reused.id() > id);
        reused.admitted();
        drop(reused);
        // Release the final group's other leases and deliberately refuse reuse.
        leases.truncate(MAX_TUNNELS * (MAX_CONNECTIONS - 1));
        let mut fresh = pool
            .acquire(route, false, |_| true, async { Ok(4) })
            .await
            .unwrap();
        fresh.admitted();
        assert_eq!(*fresh.connection(), 4);
        assert_eq!(pool.connections.available_permits(), 0);
        drop(fresh);
        assert_eq!(pool.connections.available_permits(), 1);
        // Cancellation while dialing must release both semaphore permits.
        let before = pool.profile.available_permits();
        assert!(tokio::time::timeout(
            Duration::from_millis(1),
            pool.acquire(route, false, |_| true, std::future::pending())
        )
        .await
        .is_err());
        assert_eq!(pool.connections.available_permits(), 1);
        assert_eq!(pool.profile.available_permits(), before);
    }

    #[tokio::test]
    async fn repeated_admission_cancellation_releases_carriers_and_both_budgets() {
        struct Resource(Arc<AtomicUsize>);
        impl Drop for Resource {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }

        let live = Arc::new(AtomicUsize::new(0));
        let pool = Pool::default();
        let route = Some("127.0.0.1:0".parse().unwrap());
        // 1,024 lease lifetimes, with a full carrier's worth of overlapping
        // leases on every round. Use the actual pool and cleanup tasks.
        for round in 0..64 {
            let mut leases = Vec::new();
            for index in 0..MAX_TUNNELS {
                let mut lease = pool
                    .acquire(route, true, |_| true, async {
                        live.fetch_add(1, Ordering::AcqRel);
                        Ok(Resource(live.clone()))
                    })
                    .await
                    .unwrap();
                assert_eq!(lease.id(), (index + 1) as u32);
                if index + 1 < MAX_TUNNELS {
                    lease.admitted();
                }
                leases.push(lease);
            }
            assert_eq!(live.load(Ordering::Acquire), 1);
            assert_eq!(pool.entries.lock().await.len(), 1);
            assert_eq!(pool.connections.available_permits(), MAX_CONNECTIONS - 1);
            assert_eq!(
                pool.profile.available_permits(),
                MAX_PROFILE_CONNECTIONS - 1
            );

            // The unadmitted lease is canceled. Existing admitted leases
            // still own their carrier, but it no longer admits new streams.
            drop(leases.pop().unwrap());
            assert!(leases.iter().all(|lease| !lease.accepting_new_streams()));
            assert_eq!(
                leases[0].entry.active.load(Ordering::Acquire),
                MAX_TUNNELS - 1
            );
            assert_eq!(live.load(Ordering::Acquire), 1);
            drop(leases);

            // Observe the real asynchronous retirement, rather than clearing
            // entries or restoring semaphore permits from the test.
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if pool.entries.lock().await.is_empty()
                        && live.load(Ordering::Acquire) == 0
                        && pool.connections.available_permits() == MAX_CONNECTIONS
                        && pool.profile.available_permits() == MAX_PROFILE_CONNECTIONS
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("carrier retirement incomplete at round {round}"));
        }
    }

    #[tokio::test]
    async fn scope_retirement_and_capacity_keep_live_leases() {
        let pool = Pool::default();
        let route = Some("127.0.0.1:0".parse().unwrap());
        let mut a = pool
            .acquire(route, true, |_| true, async { Ok(1) })
            .await
            .unwrap();
        a.admitted();
        let b = pool
            .acquire(route, true, |_| true, async { Ok(2) })
            .await
            .unwrap();
        assert_eq!(
            (*a.connection(), *b.connection(), a.id(), b.id()),
            (1, 1, 1, 2)
        );
        drop(b);
        let mut c = pool
            .acquire(route, true, |_| true, async { Ok(3) })
            .await
            .unwrap();
        c.admitted();
        assert_eq!((*a.connection(), *c.connection()), (1, 3));
        assert_eq!(c.id(), 1);
        assert!(!a.shares_connection(&c));
        let mut d = pool
            .acquire(route, false, |_| true, async { Ok(4) })
            .await
            .unwrap();
        d.admitted();
        assert_eq!(*d.connection(), 4);
        let other = Some("127.0.0.2:0".parse().unwrap());
        let e = pool
            .acquire(other, true, |_| true, async { Ok(5) })
            .await
            .unwrap();
        assert_eq!(*e.connection(), 5);
        assert!(matches!(
            pool.acquire(other, false, |_| true, async { Ok(6) }).await,
            Err(ClientError::Open(crate::protocol::ErrorCode::ResourceLimit))
        ));
        drop(a);
        assert!(pool
            .acquire(other, false, |_| true, async { Ok(6) })
            .await
            .is_ok());
    }
}
