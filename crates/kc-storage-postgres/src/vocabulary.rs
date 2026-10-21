//! PostgreSQL names this crate relies on outside of its SQL statements.

/// Transaction-local settings that the row-level security policies read.
pub mod setting {
    /// The tenant a tenant transaction is bound to.
    pub const TENANT_ID: &str = "kc.tenant_id";
    /// [`ON`] in tenant management transactions.
    pub const SYSTEM: &str = "kc.system";
    pub const ON: &str = "on";
}

/// SQLSTATE error codes.
pub(crate) mod sqlstate {
    pub(crate) const UNIQUE_VIOLATION: &str = "23505";
    pub(crate) const FOREIGN_KEY_VIOLATION: &str = "23503";
    pub(crate) const CHECK_VIOLATION: &str = "23514";
    pub(crate) const SERIALIZATION_FAILURE: &str = "40001";
    pub(crate) const DEADLOCK_DETECTED: &str = "40P01";
    pub(crate) const LOCK_NOT_AVAILABLE: &str = "55P03";
}

/// Constraints are named `<table>__<label>`; the label names the unique field, the referenced
/// entity or the violated rule (words separated by `_`).
pub(crate) mod constraint {
    pub(crate) const LABEL_SEPARATOR: &str = "__";
    pub(crate) const LABEL_WORD_SEPARATOR: char = '_';
    pub(crate) const MESSAGE_WORD_SEPARATOR: &str = " ";
}

/// The shape of unique violation details: `Key (a, b)=(x, y) already exists.`
pub(crate) mod detail {
    pub(crate) const VALUES_START: &str = ")=(";
    pub(crate) const VALUES_END: char = ')';
    pub(crate) const VALUE_SEPARATOR: &str = ", ";
}
