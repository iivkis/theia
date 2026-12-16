//! Native socket and read-only OS primitives, independent of product runtime.
//! Product-specific ownership, policy and admission remain in the application.

pub mod network_generation;
pub mod tcp_controller;
pub mod udp_metadata;
#[cfg(windows)]
pub mod windows_folders;
