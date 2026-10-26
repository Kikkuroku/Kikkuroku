//! Ports for watching a storage backend at work.

use std::fmt::Debug;
use std::time::Duration;

use kc_model::EntityKind;

use crate::error::StorageError;

/// What a repository operation does to its entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Access {
    Read,
    Write,
    Delete,
}

impl Access {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Delete => "delete",
        }
    }
}

/// A timed piece of storage work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Work {
    /// Starting a transaction, waiting for a connection included.
    Begin,
    Operation(EntityKind, Access),
    Commit,
}

/// Receives how long each piece of a backend's work took and the error it ended with.
pub trait StorageObserver: Send + Sync + Debug {
    fn observe(&self, work: Work, elapsed: Duration, error: Option<&StorageError>);
}

/// Observes nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct Unobserved;

impl StorageObserver for Unobserved {
    fn observe(&self, _: Work, _: Duration, _: Option<&StorageError>) {}
}

/// The connections of a backend's pool at one moment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolStats {
    /// Open connections, idle ones included.
    pub open: u32,
    pub idle: u32,
    pub max: u32,
}
