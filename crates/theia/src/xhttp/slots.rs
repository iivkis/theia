//! Product route identity for the independent one-shot session cache.
pub(crate) type Cache<T> = theia_client::session_slots::Cache<T, crate::network_scope::Scope>;
