use std::time::Instant;

/// Whether reads may trust the cache: only while every invalidation is heard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coherence {
    Following,
    /// Reads go to the storage until the bus is heard again.
    Bypassed {
        since: Instant,
    },
}

impl Coherence {
    #[must_use]
    pub(crate) fn bypassed(self, now: Instant) -> Self {
        match self {
            Self::Following => Self::Bypassed { since: now },
            bypassed @ Self::Bypassed { .. } => bypassed,
        }
    }

    pub fn is_following(self) -> bool {
        self == Self::Following
    }
}
