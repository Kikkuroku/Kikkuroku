use std::error::Error;
use std::fmt;

use kc_model::PolicyId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompileErrorKind {
    /// An aggregate names a policy that does not exist.
    Unknown,
    /// An aggregate contains itself, directly or through other aggregates.
    Cycle,
    /// Aggregates nest deeper than the limit.
    TooDeep,
    /// An aggregate decides more policies than the limit, each counted as often as it is
    /// reached.
    TooLarge,
}

/// Why policies do not compile, and the policy concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompileError {
    kind: CompileErrorKind,
    policy: PolicyId,
}

impl CompileError {
    pub(super) const fn new(kind: CompileErrorKind, policy: PolicyId) -> Self {
        Self { kind, policy }
    }

    pub const fn kind(&self) -> CompileErrorKind {
        self.kind
    }

    /// The missing policy, the aggregate closing the cycle, or the aggregate over a limit.
    pub const fn policy(&self) -> PolicyId {
        self.policy
    }
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.policy)
    }
}

impl Error for CompileError {}
