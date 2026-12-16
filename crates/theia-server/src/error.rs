//! Stable server authorization and generation publication outcomes.
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveAuthError {
    InvalidCandidate,
    RequiresRestart,
    StaleRevision,
    ForeignStage,
    Unavailable,
    RevisionExhausted,
}

impl fmt::Display for LiveAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidCandidate => "invalid authorization candidate",
            Self::RequiresRestart => "candidate changes restart-only settings",
            Self::StaleRevision => "authorization revision changed before commit",
            Self::ForeignStage => "staged update belongs to another running server",
            Self::Unavailable => "authorization snapshot unavailable",
            Self::RevisionExhausted => "authorization revision exhausted",
        };
        f.write_str(message)
    }
}
impl std::error::Error for LiveAuthError {}
