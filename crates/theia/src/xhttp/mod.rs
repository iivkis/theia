//! HTTP carrier-independent SmartTheia session lifecycle.
#[cfg(any(feature = "client-runtime", test))]
pub(crate) mod session;
#[cfg(any(feature = "client-runtime", test))]
pub(crate) mod slots;
#[cfg(feature = "server-runtime")]
pub(crate) mod server_session;
