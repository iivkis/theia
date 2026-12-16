//! Bind shared publication primitives to the OS-observed network scope.
pub(crate) use theia_transport::evidence::{deadline, expiry, live, push_bounded, Publication};

pub(crate) type ScopedDecision =
    theia_transport::evidence::ScopedDecision<crate::network_scope::Scope>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};
    #[test]
    fn scoped_decisions_expire_and_reject_late_publication() {
        let now = Instant::now();
        let ttl = Duration::from_secs(2);
        let scope = Some(crate::network_scope::Scope::fixture(
            "127.0.0.1:0".parse().unwrap(),
            1,
        ));
        let mut cache = ScopedDecision::default();
        let (generation, _) = cache.observe(scope, now);
        assert!(cache.record(generation, now, ttl));
        assert!(!cache.record(generation, now + Duration::from_secs(1), ttl));
        let (next, cached) = cache.observe(scope, now + ttl);
        assert!(!cached);
        assert_ne!(generation, next);
        assert!(!cache.record(generation, now + ttl, ttl));
        assert!(cache.record(next, now + ttl, ttl));
    }
}
