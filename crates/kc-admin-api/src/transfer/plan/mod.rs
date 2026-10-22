//! The pure planner: what an import creates and in which order, decided from a document and a
//! snapshot of the realm alone. Ids of new entities are derived from their natural keys, so the
//! same document planned against the same realm always yields the same plan.

mod entities;
mod names;
mod select;
mod selection;
mod steps;

use kc_model::vocabulary::separator::GROUP_PATH;
use kc_model::{
    Client, ClientIdentifier, ClientScope, Credential, Group, GroupId, Role, RoleId, RoleName,
    ScopeName, Secret, Timestamp, User, UserId, Username,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use self::entities::Context;
use self::selection::Selection;
use super::document::RealmDocument;
use super::snapshot::{GroupPath, Snapshot};
use crate::error::FieldErrors;
use crate::vocabulary::derivation;
use crate::vocabulary::separator::{INDEX_CLOSE, INDEX_OPEN};

/// What an import does with a document entity whose natural key the realm already holds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportStrategy {
    /// Refuse the import.
    #[default]
    Fail,
    /// Keep the realm's entity, and leave out what the document nests below it.
    Skip,
}

/// What an import does, in order, and what it leaves out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub steps: Vec<Step>,
    pub created: Vec<Entry>,
    pub skipped: Vec<Entry>,
}

/// One change of an import. Composites and scope mappings follow once every role exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    CreateClientScope(ClientScope),
    CreateRole(Role),
    CreateClient(Client),
    CreateUser(User),
    UpdateRole(Role),
    UpdateClientScope(ClientScope),
    UpdateClient(Client),
    CreateGroup(Group),
    CreateCredential(Credential),
    /// A password in plain text, checked against the realm's policy already, to be hashed.
    SetPassword {
        user: User,
        password: Secret,
    },
    GrantRole {
        user: UserId,
        role: RoleId,
    },
    JoinGroup {
        user: UserId,
        group: GroupId,
    },
}

/// A document entity by natural key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum Entry {
    ClientScope {
        name: ScopeName,
    },
    Role {
        #[serde(skip_serializing_if = "Option::is_none")]
        client: Option<ClientIdentifier>,
        name: RoleName,
    },
    Client {
        client_id: ClientIdentifier,
    },
    Group {
        path: String,
    },
    User {
        username: Username,
    },
}

/// Plans importing `document` into the realm `snapshot` shows, at `now`. Fails with every
/// error at once, each on its field in the document.
pub fn plan(
    document: &RealmDocument,
    snapshot: &Snapshot,
    strategy: ImportStrategy,
    now: Timestamp,
) -> Result<Plan, FieldErrors> {
    let selection = Selection::of(document, snapshot, strategy)?;
    let context = Context {
        snapshot,
        names: selection.names(snapshot),
        now,
    };
    let planned = selection.planned(&context)?;
    Ok(Plan {
        created: planned.created(),
        skipped: selection.skipped(),
        steps: planned.steps(),
    })
}

/// Every value, or every error of every failure.
fn all<T>(
    results: impl IntoIterator<Item = Result<T, FieldErrors>>,
) -> Result<Vec<T>, FieldErrors> {
    let (values, failures): (Vec<_>, Vec<_>) = results.into_iter().partition(Result::is_ok);
    let errors: FieldErrors = failures
        .into_iter()
        .filter_map(Result::err)
        .flatten()
        .collect();
    if errors.is_empty() {
        Ok(values.into_iter().filter_map(Result::ok).collect())
    } else {
        Err(errors)
    }
}

/// Both values, or the errors of both.
fn both<A, B>(
    first: Result<A, FieldErrors>,
    second: Result<B, FieldErrors>,
) -> Result<(A, B), FieldErrors> {
    match (first, second) {
        (Ok(first), Ok(second)) => Ok((first, second)),
        (first, second) => Err(first
            .err()
            .into_iter()
            .chain(second.err())
            .flatten()
            .collect()),
    }
}

/// `errors` as errors of the members of the object at `field`.
fn within(field: &str, errors: FieldErrors) -> FieldErrors {
    errors
        .into_iter()
        .map(|error| error.within(field))
        .collect()
}

/// `field[index]`.
fn indexed(field: &str, index: usize) -> String {
    format!("{field}{INDEX_OPEN}{index}{INDEX_CLOSE}")
}

/// The name an imported entity's id is derived from.
fn derived_name(namespace: &str, key: &str) -> String {
    [namespace, derivation::SEPARATOR, key].concat()
}

/// `/a/b`.
fn display_path(path: &GroupPath) -> String {
    path.iter()
        .flat_map(|name| [GROUP_PATH.to_string(), name.to_string()])
        .collect()
}

#[cfg(test)]
mod tests;
