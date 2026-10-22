//! Realm documents (M9): a versioned format whose entities refer to each other by natural keys.
//! An import reads a [`Snapshot`] of the realm, plans the changes with the pure [`plan`] and
//! performs them with [`apply`] in the caller's transaction.

mod apply;
mod document;
mod plan;
mod snapshot;

use schemars::JsonSchema;
use serde::Serialize;

pub use self::apply::{Target, apply};
pub use self::document::{
    ClientAuthenticationDocument, ClientDocument, ClientScopeDocument, FormatVersion,
    GroupDocument, HashedPassword, MapperDocument, PasswordDocument, PlainPassword, RealmDocument,
    RoleDocument, RoleRef, RoleRefs, UserDocument,
};
pub use self::plan::{Entry, ImportStrategy, Plan, Step, plan};
pub use self::snapshot::{GroupPath, RoleKey, Snapshot, group_paths};
use crate::representation::RealmRepresentation;

/// What an import did, or would do in a dry run.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    pub realm: RealmRepresentation,
    pub dry_run: bool,
    pub created: Vec<Entry>,
    /// Document entities the realm held already.
    pub skipped: Vec<Entry>,
}
