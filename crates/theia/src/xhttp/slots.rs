//! One demand-triggered, short-lived, destination-free admitted HTTP stream.
//! No detached work, new carrier dials, or reusable authorization tokens.
use crate::{net::error::ClientError, network_scope::Scope};
use std::{future::Future, sync::Mutex, time::Duration};
use tokio::{
    sync::Notify,
    time::{sleep_until, timeout_at, Instant},
};

const TTL: Duration = Duration::from_secs(2);

struct Slot<T> {
    scope: Scope,
    stream_up: bool,
    digest: [u8; 32],
    expires: Instant,
    prepared: T,
}

pub(crate) struct Cache<T> {
    // Allocate the storage once per cache, not on every admitted slot.
    // Keep carrier values small even when a prepared HTTP stream is large.
    slot: Box<Mutex<Option<Slot<T>>>>,
    demand: Mutex<Option<[u8; 32]>>,
    wake: Notify,
}

impl<T> Default for Cache<T> {
    fn default() -> Self {
        Self {
            slot: Box::new(Mutex::new(None)),
            demand: Mutex::new(None),
            wake: Notify::new(),
        }
    }
}

impl<T> Cache<T> {
    // At most one future attempt per successful application operation;
    // Notify coalesces demand and cannot accumulate an unbounded queue.
    pub(crate) fn request(&self, digest: [u8; 32]) {
        if let Ok(mut demand) = self.demand.lock() {
            *demand = Some(digest);
            self.wake.notify_one();
        }
    }

    pub(crate) fn take(
        &self,
        scope: Option<Scope>,
        stream_up: bool,
        digest: [u8; 32],
        valid: impl FnOnce(&T) -> bool,
    ) -> Option<T> {
        let slot = self.slot.lock().ok()?.take()?;
        if Some(slot.scope) == scope
            && slot.stream_up == stream_up
            && slot.digest == digest
            && Instant::now() < slot.expires
            && valid(&slot.prepared)
        {
            Some(slot.prepared)
        } else {
            None
        }
    }

    pub(crate) fn occupied(&self) -> Result<bool, ClientError> {
        Ok(self
            .slot
            .lock()
            .map_err(|_| ClientError::Configuration)?
            .is_some())
    }

    fn clear(&self) {
        if let Ok(mut slot) = self.slot.lock() {
            slot.take();
        }
    }

    /// The runtime's generation-scoped maintenance future owns the slot.
    /// On cancellation the guard drops all unused HTTP stream ownership.
    pub(crate) async fn maintain<F, Fut>(&self, prepare: F) -> Result<(), ClientError>
    where
        F: Fn([u8; 32]) -> Fut,
        Fut: Future<Output = Result<(Scope, bool, T), ClientError>>,
    {
        let _cleanup = Cleanup(self);
        let mut requested = false;
        loop {
            if !requested {
                self.wake.notified().await;
            }
            requested = false;
            let digest = self
                .demand
                .lock()
                .map_err(|_| ClientError::Configuration)?
                .take();
            let Some(digest) = digest else {
                continue;
            };
            let expires = Instant::now() + TTL;
            let Ok(Ok((scope, stream_up, prepared))) = timeout_at(expires, prepare(digest)).await
            else {
                continue;
            };
            if Instant::now() >= expires {
                continue;
            }
            *self.slot.lock().map_err(|_| ClientError::Configuration)? = Some(Slot {
                scope,
                stream_up,
                digest,
                expires,
                prepared,
            });
            loop {
                tokio::select! {
                    _ = sleep_until(expires) => {
                        self.clear();
                        let mut demand = self.demand.lock().map_err(|_| ClientError::Configuration)?;
                        if *demand == Some(digest) {
                            demand.take();
                        }
                        requested = demand.is_some();
                        break;
                    }
                    _ = self.wake.notified() => {
                        let next = {
                            let mut demand = self.demand.lock().map_err(|_| ClientError::Configuration)?;
                            if *demand == Some(digest) && self.occupied()? {
                                // The existing one-shot slot satisfies this
                                // demand; expiry must not trigger a replay.
                                demand.take();
                                None
                            } else {
                                *demand
                            }
                        };
                        if next.is_some() && (!self.occupied()? || next != Some(digest)) {
                            self.clear();
                            requested = true;
                            break;
                        }
                    }
                }
            }
        }
    }
}

struct Cleanup<'a, T>(&'a Cache<T>);
impl<T> Drop for Cleanup<'_, T> {
    fn drop(&mut self) {
        self.0.clear();
        // A cancelled generation-scoped worker must not leave a queued
        // pre-admission request to be replayed by a subsequent worker.
        if let Ok(mut demand) = self.0.demand.lock() {
            demand.take();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scope(epoch: u64) -> Scope {
        Scope::fixture("127.0.0.1:0".parse().unwrap(), epoch)
    }
    fn put(cache: &Cache<u32>, route: Scope, mode: bool, expires: Instant) {
        *cache.slot.lock().unwrap() = Some(Slot {
            scope: route,
            stream_up: mode,
            digest: [1; 32],
            expires,
            prepared: 7,
        });
    }
    #[test]
    fn cache_layout_does_not_scale_with_prepared_stream_size() {
        assert_eq!(
            std::mem::size_of::<Cache<[u8; 4096]>>(),
            std::mem::size_of::<Cache<u8>>()
        );
    }

    #[tokio::test]
    async fn one_shot_slot_requires_current_scope_mode_expiry_and_carrier() {
        let cache = Cache::default();
        for (route, mode, expired, alive) in [
            (scope(2), false, false, true),
            (scope(1), true, false, true),
            (scope(1), false, true, true),
            (scope(1), false, false, false),
        ] {
            let expires = if expired {
                Instant::now()
            } else {
                Instant::now() + TTL
            };
            put(&cache, scope(1), false, expires);
            assert!(cache.take(Some(route), mode, [1; 32], |_| alive).is_none());
            assert!(!cache.occupied().unwrap());
        }
        put(&cache, scope(1), false, Instant::now() + TTL);
        assert!(cache
            .take(Some(scope(1)), false, [2; 32], |_| true)
            .is_none());
        put(&cache, scope(1), false, Instant::now() + TTL);
        assert_eq!(
            cache.take(Some(scope(1)), false, [1; 32], |_| true),
            Some(7)
        );
        assert!(cache
            .take(Some(scope(1)), false, [1; 32], |_| true)
            .is_none());
    }
    #[tokio::test(start_paused = true)]
    async fn same_digest_demand_is_coalesced_but_new_digest_replaces_unused_slot() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let cache = Arc::new(Cache::default());
        let prepared = Arc::new(AtomicUsize::new(0));
        let worker = tokio::spawn({
            let cache = cache.clone();
            let prepared = prepared.clone();
            async move {
                cache
                    .maintain(|digest| {
                        let prepared = prepared.clone();
                        async move {
                            prepared.fetch_add(1, Ordering::SeqCst);
                            Ok((scope(1), false, digest))
                        }
                    })
                    .await
            }
        });
        let await_slot = |digest| {
            let cache = cache.clone();
            async move {
                tokio::time::timeout(TTL, async {
                    loop {
                        if cache
                            .slot
                            .lock()
                            .unwrap()
                            .as_ref()
                            .is_some_and(|s| s.digest == digest)
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                })
                .await
                .unwrap();
            }
        };
        cache.request([1; 32]);
        await_slot([1; 32]).await;
        cache.request([1; 32]);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(prepared.load(Ordering::SeqCst), 1);
        cache.request([2; 32]);
        await_slot([2; 32]).await;
        assert_eq!(prepared.load(Ordering::SeqCst), 2);
        cache.request([2; 32]);
        tokio::time::sleep(Duration::from_millis(1)).await;
        tokio::time::sleep(TTL).await;
        assert!(!cache.occupied().unwrap());
        assert_eq!(prepared.load(Ordering::SeqCst), 2);
        worker.abort();
        let _ = worker.await;
    }

    #[tokio::test]
    async fn maintenance_cancellation_drops_pending_demand_and_inflight_prepare() {
        let cache = Cache::<u32>::default();
        let (entered, observed) = tokio::sync::oneshot::channel();
        let entered = Mutex::new(Some(entered));
        cache.request([1; 32]);
        let mut worker = Box::pin(cache.maintain(|digest| {
            assert_eq!(digest, [1; 32]);
            entered.lock().unwrap().take().unwrap().send(()).unwrap();
            std::future::pending::<Result<(Scope, bool, u32), ClientError>>()
        }));
        tokio::select! {
            result = &mut worker => panic!("unexpected completion: {result:?}"),
            result = observed => result.unwrap(),
        }
        cache.request([2; 32]);
        drop(worker);
        assert!(cache.demand.lock().unwrap().is_none());
        assert!(!cache.occupied().unwrap());
    }

    #[tokio::test]
    async fn maintenance_cancellation_drops_unused_slot() {
        let cache = Cache::default();
        cache.request([1; 32]);
        let mut worker = Box::pin(cache.maintain(|digest| async move {
            assert_eq!(digest, [1; 32]);
            Ok((scope(1), false, 7))
        }));
        tokio::select! {
            result = &mut worker => panic!("unexpected completion: {result:?}"),
            _ = async { while !cache.occupied().unwrap() { tokio::task::yield_now().await; } } => {}
        }
        assert!(cache.occupied().unwrap());
        drop(worker);
        assert!(!cache.occupied().unwrap());
    }
}
