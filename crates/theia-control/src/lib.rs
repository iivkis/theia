//! Typed control-plane values, independent of OS handles and runtime authority.

#![forbid(unsafe_code)]

pub mod management;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Server,
    Client,
}

impl Role {
    /// Whether this role's operations are compiled into the current profile.
    pub const fn compiled(self) -> bool {
        match self {
            Self::Server => cfg!(feature = "server-runtime"),
            Self::Client => cfg!(feature = "client-runtime"),
        }
    }
}

pub fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
