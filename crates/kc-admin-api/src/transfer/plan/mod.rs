//! The pure planner: what an import writes, overwrites and deletes and in which order, decided
//! from a document and a snapshot of the realm alone. Ids of new entities are derived from their
//! natural keys, so the same document planned against the same realm always yields the same plan.

mod entities;
mod ids;
mod leftovers;
mod names;
mod select;
mod selection;
mod steps;
mod written;

use kc_model::vocabulary::separator::GROUP_PATH;
use kc_model::{
    Client, ClientId, ClientIdentifier, ClientScope, ClientScopeId, Credential, Group, GroupId,
    Realm, RealmName, Role, RoleId, RoleName, ScopeName, Secret, Timestamp, User, UserId, Username,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use self::entities::Context;
use self::leftovers::Leftovers;
use self::selection::Selection;
use self::written::{Outcome, Written};
use super::document::RealmDocument;
use super::snapshot::{GroupPath, Snapshot};
use crate::error::FieldErrors;
use crate::vocabulary::document as member;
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
    /// Replace the realm's entity with the document's, and the realm's settings with the
    /// document's. Users are never overwritten but skipped.
    Overwrite,
}

/// What an import does with the realm's entities a document leaves out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Pruning {
    #[default]
    Keep,
    /// Delete the client scopes, realm roles, clients, client roles and groups an import
    /// created; users and entities created otherwise always stay.
    DeleteImported,
}

/// How an import treats what the realm holds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportPolicy {
    pub strategy: ImportStrategy,
    pub pruning: Pruning,
}

/// What an import does, in order, and with which entities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The realm once the import is done.
    pub realm: Realm,
    pub steps: Vec<Step>,
    pub entries: Entries,
}

/// The entities of an import by what it does with them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Entries {
    pub created: Vec<Entry>,
    pub updated: Vec<Entry>,
    /// Overwritten with what they hold already.
    pub unchanged: Vec<Entry>,
    /// Document entities the realm held already, kept as they are.
    pub skipped: Vec<Entry>,
    /// The realm's entities an import created and the document leaves out.
    pub deleted: Vec<Entry>,
}

/// One change of an import. Composites, scope mappings and overwritten entities follow once
/// every role exists; deletions come last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    UpdateRealm(Box<Realm>),
    CreateClientScope(ClientScope),
    CreateRole(Role),
    CreateClient(Client),
    CreateUser(User),
    UpdateRole(Role),
    UpdateClientScope(ClientScope),
    UpdateClient(Client),
    CreateGroup(Group),
    UpdateGroup(Group),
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
    RevokeRole {
        user: UserId,
        role: RoleId,
    },
    JoinGroup {
        user: UserId,
        group: GroupId,
    },
    /// Also deletes its subgroups.
    DeleteGroup(GroupId),
    /// Also deletes its roles and service account.
    DeleteClient(ClientId),
    DeleteRole(RoleId),
    DeleteClientScope(ClientScopeId),
}

/// An entity of an import by natural key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum Entry {
    /// The realm's settings.
    Realm {
        name: RealmName,
    },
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
    policy: ImportPolicy,
    now: Timestamp,
) -> Result<Plan, FieldErrors> {
    let settings = document
        .realm
        .clone()
        .apply(snapshot.realm.clone())
        .map_err(|errors| within(member::REALM, errors));
    let (settings, selection) = both(settings, Selection::of(document, snapshot, policy.strategy))?;
    let realm = (policy.strategy == ImportStrategy::Overwrite)
        .then(|| Written::whole(settings, Some(snapshot.realm.clone())));
    let leftovers = Leftovers::of(document, snapshot, policy);
    let context = Context {
        snapshot,
        names: selection.names(snapshot, &leftovers),
        now,
    };
    let built = selection.built(&context)?;
    let outcomes: Vec<(Outcome, Entry)> = realm
        .iter()
        .map(|realm| {
            let entry = Entry::Realm {
                name: realm.complete.name.clone(),
            };
            (realm.outcome(), entry)
        })
        .chain(built.outcomes())
        .collect();
    let with = |wanted: Outcome| -> Vec<Entry> {
        outcomes
            .iter()
            .filter(|(outcome, _)| *outcome == wanted)
            .map(|(_, entry)| entry.clone())
            .collect()
    };
    let entries = Entries {
        created: with(Outcome::Created),
        updated: with(Outcome::Updated),
        unchanged: with(Outcome::Unchanged),
        skipped: selection.skipped(),
        deleted: leftovers.entries(),
    };
    let steps = realm
        .iter()
        .filter_map(Written::update)
        .map(|realm| Step::UpdateRealm(Box::new(realm)))
        .chain(built.steps())
        .chain(leftovers.steps())
        .collect();
    Ok(Plan {
        realm: realm.map_or_else(|| snapshot.realm.clone(), |realm| realm.complete),
        steps,
        entries,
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

/// `/a/b`.
fn display_path(path: &GroupPath) -> String {
    path.iter()
        .flat_map(|name| [GROUP_PATH.to_string(), name.to_string()])
        .collect()
}

#[cfg(test)]
mod tests;
