//! HTTP carrier-independent SmartTheia session lifecycle.
pub(crate) mod session;
pub(crate) mod slots;

#[cfg(any(feature = "server-runtime", test))]
pub(crate) mod server_session;
