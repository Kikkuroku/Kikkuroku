//! The pure planner: what an import writes, overwrites and deletes and in which order, decided
//! from a document and a snapshot of the realm alone. Ids of new entities are derived from their
//! natural keys, so the same document planned against the same realm always yields the same plan.

mod authorization;
mod authz;
mod entities;
mod extensions;
mod ids;
mod leftovers;
mod names;
mod organizations;
mod providers;
mod select;
mod selection;
mod steps;
mod texts;
mod uses;
mod written;

pub(crate) use self::entities::{imported_target, representation};
pub(crate) use self::extensions::{
    Inspection, Installations, PlannedExtensions, plan_extensions, verified_modules,
    written_modules,
};
pub(crate) use self::uses::component_uses;

use kc_broker::Presets;
use kc_core::user_profile::ValidatorRegistry;
use kc_crypto::HashVerifiers;
use kc_model::authz::{AdminPermission, Policy, PolicyOwner};
use kc_model::resource_server::{Resource, ResourcePermission, ResourceScope, ServerContext};
use kc_model::validation::{FieldPath, Validated, both, within};
use kc_model::{
    AdminPermissionId, Alias, Client, ClientId, ClientIdentifier, ClientScope, ClientScopeId,
    Credential, FederatedIdentity, Group, GroupId, IdentityProvider, IdentityProviderId,
    IdentityProviderMapper, IdentityProviderMapperId, Locale, LocalizedTexts, Organization,
    OrganizationMember, PermissionName, PolicyId, PolicyName, ProviderId, Realm, RealmName,
    ResourceId, ResourcePermissionId, ResourceScopeId, Role, RoleId, RoleName, ScopeName, Secret,
    Timestamp, User, UserConsent, UserId, Username,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use self::entities::Context;
use self::leftovers::Leftovers;
use self::selection::Selection;
use self::written::{Outcome, Written};
use super::document::RealmDocument;
use super::snapshot::{Snapshot, display_path};
use crate::vocabulary::document as member;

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
    /// Delete the client scopes, realm roles, clients, client roles, groups, identity providers,
    /// policies, permissions and WebAssembly components an import created; users, localized
    /// texts, organizations with their groups and entities created otherwise always stay.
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

impl Entries {
    /// These entries followed by `next`, those of a later part of the same import.
    #[must_use]
    pub fn followed_by(self, next: Self) -> Self {
        let joined =
            |first: Vec<Entry>, second: Vec<Entry>| first.into_iter().chain(second).collect();
        Self {
            created: joined(self.created, next.created),
            updated: joined(self.updated, next.updated),
            unchanged: joined(self.unchanged, next.unchanged),
            skipped: joined(self.skipped, next.skipped),
            deleted: joined(self.deleted, next.deleted),
        }
    }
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
    /// Organizations' groups need the membership first.
    JoinGroup {
        user: UserId,
        group: GroupId,
    },
    JoinOrganization(OrganizationMember),
    LinkIdentity(FederatedIdentity),
    GrantConsent(UserConsent),
    PutTexts(LocalizedTexts),
    CreateIdentityProvider(Box<IdentityProvider>),
    UpdateIdentityProvider(Box<IdentityProvider>),
    DeleteIdpMapper(IdentityProviderMapperId),
    CreateIdpMapper(IdentityProviderMapper),
    UpdateIdpMapper(IdentityProviderMapper),
    CreateOrganization(Box<Organization>),
    UpdateOrganization(Box<Organization>),
    CreatePolicy(Policy),
    UpdatePolicy(Policy),
    CreatePermission(AdminPermission),
    UpdatePermission(AdminPermission),
    CreateResourceScope(ResourceScope),
    UpdateResourceScope(ResourceScope),
    CreateResource(Resource),
    UpdateResource(Resource),
    CreateResourcePermission(ResourcePermission),
    UpdateResourcePermission(ResourcePermission),
    DeleteResourcePermission(ServerContext, ResourcePermissionId),
    DeleteResource(ServerContext, ResourceId),
    DeleteResourceScope(ServerContext, ResourceScopeId),
    DeletePermission(AdminPermissionId),
    DeletePolicy(PolicyOwner, PolicyId),
    /// Also deletes its mappers and the accounts linked with it.
    DeleteIdentityProvider(IdentityProviderId),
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
    /// The realm's texts of one locale.
    Localization {
        locale: Locale,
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
    IdentityProvider {
        alias: Alias,
    },
    Organization {
        alias: Alias,
    },
    OrganizationGroup {
        organization: Alias,
        path: String,
    },
    Policy {
        name: PolicyName,
    },
    Permission {
        name: PermissionName,
    },
    /// A WebAssembly component installed in the realm.
    Extension {
        name: ProviderId,
    },
}

/// Plans importing `document` into the realm `snapshot` shows, at `now`. Fails with every
/// error at once, each on its field in the document.
pub fn plan(
    document: &RealmDocument,
    snapshot: &Snapshot,
    policy: ImportPolicy,
    presets: &Presets,
    validators: &ValidatorRegistry,
    verifiers: &HashVerifiers,
    now: Timestamp,
) -> Validated<Plan> {
    let settings = document
        .realm
        .clone()
        .apply(snapshot.realm.clone())
        .map_err(|errors| within(&FieldPath::member(member::REALM), errors));
    let (settings, selection) = both(settings, Selection::of(document, snapshot, policy.strategy))?;
    let realm = (policy.strategy == ImportStrategy::Overwrite)
        .then(|| Written::whole(settings, Some(snapshot.realm.clone())));
    let leftovers = Leftovers::of(document, snapshot, policy);
    let context = Context {
        snapshot,
        names: selection.names(snapshot, &leftovers),
        presets,
        validators,
        verifiers,
        organizations_enabled: realm
            .as_ref()
            .map_or(&snapshot.realm, |realm| &realm.complete)
            .organizations_enabled,
        now,
    };
    let built = selection.built(&context, &leftovers)?;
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

#[cfg(test)]
mod tests;
