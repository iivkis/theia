//! Server-owned components independent of the product composition layer.

#![forbid(unsafe_code)]

pub mod authorization;
pub mod error;
pub mod listener_supervision;
pub mod quota;
pub mod runtime_generation;
