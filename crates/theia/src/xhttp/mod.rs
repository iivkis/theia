//! HTTP carrier-independent SmartTheia session lifecycle.
pub(crate) mod frame_reader;
#[cfg(feature = "server-runtime")]
pub(crate) mod server_session;
#[cfg(any(feature = "client-runtime", test))]
pub(crate) mod session;
#[cfg(any(feature = "client-runtime", test))]
pub(crate) mod slots;

#[cfg(any(feature = "client-runtime", feature = "server-runtime"))]
pub(crate) mod h2_write;

#[cfg(any(feature = "client-runtime", feature = "server-runtime"))]
pub(crate) mod h3_write;
