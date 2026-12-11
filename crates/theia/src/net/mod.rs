//! Shared network infrastructure; protocol-specific state remains in its owner.
pub(crate) mod address;
#[cfg(any(feature = "client-runtime", feature = "server-runtime", test))]
pub(crate) mod boringssl;
// Feasibility gate: not linked into the product or selectable at runtime.
#[cfg(test)]
mod boringssl_quic;
pub(crate) mod error;
pub(crate) mod evidence;
pub(crate) mod guarded_io;
pub(crate) mod probe;
pub(crate) mod tls;
