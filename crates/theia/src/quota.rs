//! Project validated server configuration into the independently compiled quota ledger.
use crate::config::{ServerPolicy, User};
use std::sync::Arc;
pub(crate) use theia_server::quota::{Lease, Ledger, Limits};

pub(crate) fn limits(policy: &ServerPolicy) -> Limits {
    Limits {
        per_user: policy.max_connections_per_user,
        total: policy.max_connections_total,
    }
}

pub(crate) fn new(policy: &ServerPolicy, users: &[User]) -> Arc<Ledger> {
    Ledger::new(limits(policy), users.iter().map(|user| user.id.as_str()))
}
