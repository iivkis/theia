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
    expires: Instant,
    prepared: T,
}

pub(crate) struct Cache<T> {
    // Allocate the storage once per cache, not on every admitted slot.
    // Keep carrier values small even when a prepared HTTP stream is large.
    slot: Box<Mutex<Option<Slot<T>>>>,
    wake: Notify,
}

impl<T> Default for Cache<T> {
    fn default() -> Self {
        Self {
            slot: Box::new(Mutex::new(None)),
            wake: Notify::new(),
        }
    }
}

impl<T> Cache<T> {
    // At most one future attempt per successful application operation;
    // Notify coalesces demand and cannot accumulate an unbounded queue.
    pub(crate) fn request(&self) {
        self.wake.notify_one();
    }

    pub(crate) fn take(
        &self,
        scope: Option<Scope>,
        stream_up: bool,
        valid: impl FnOnce(&T) -> bool,
    ) -> Option<T> {
        let slot = self.slot.lock().ok()?.take()?;
        if Some(slot.scope) == scope
            && slot.stream_up == stream_up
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
        F: Fn() -> Fut,
        Fut: Future<Output = Result<(Scope, bool, T), ClientError>>,
    {
        let _cleanup = Cleanup(self);
        let mut requested = false;
        loop {
            if !requested {
                self.wake.notified().await;
            }
            requested = false;
            let expires = Instant::now() + TTL;
            let Ok(Ok((scope, stream_up, prepared))) = timeout_at(expires, prepare()).await else {
                continue;
            };
            if Instant::now() >= expires {
                continue;
            }
            *self.slot.lock().map_err(|_| ClientError::Configuration)? = Some(Slot {
                scope,
                stream_up,
                expires,
                prepared,
            });
            loop {
                tokio::select! {
                    _ = sleep_until(expires) => {
                        self.clear();
                        break;
                    }
                    _ = self.wake.notified() => {
                        if !self.occupied()? {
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
            assert!(cache.take(Some(route), mode, |_| alive).is_none());
            assert!(!cache.occupied().unwrap());
        }
        put(&cache, scope(1), false, Instant::now() + TTL);
        assert_eq!(cache.take(Some(scope(1)), false, |_| true), Some(7));
        assert!(cache.take(Some(scope(1)), false, |_| true).is_none());
    }
    #[tokio::test]
    async fn maintenance_cancellation_drops_unused_slot() {
        let cache = Cache::default();
        cache.request();
        let mut worker = Box::pin(cache.maintain(|| async { Ok((scope(1), false, 7)) }));
        tokio::select! {
            result = &mut worker => panic!("unexpected completion: {result:?}"),
            _ = async { while !cache.occupied().unwrap() { tokio::task::yield_now().await; } } => {}
        }
        assert!(cache.occupied().unwrap());
        drop(worker);
        assert!(!cache.occupied().unwrap());
    }
}
