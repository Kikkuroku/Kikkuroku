mod entities;
mod hierarchy;

use std::collections::BTreeMap;

use kc_model::authz::{Policy, PolicyOwner};
use kc_model::{
    AdminPermissionId, Alias, ClientId, ClientIdentifier, ClientScopeId, GroupId,
    IdentityProviderId, PermissionName, PolicyName, RoleId, ScopeName,
};

use super::{Entry, ImportPolicy, Pruning, Step, display_path};
use crate::transfer::document::RealmDocument;
use crate::transfer::snapshot::{GroupPath, RoleKey, Snapshot};

use self::entities::{
    clients, identity_providers, outermost_first, permissions, policies, realm_roles, scopes,
};
use self::hierarchy::{client_roles, groups, parent};

/// The realm's entities an import deletes: created by an import, as their derived ids show, and
/// left out of the document since. Entities created otherwise always stay, and so does what the
/// document nests below an entity it skips.
#[derive(Debug, Default)]
pub(super) struct Leftovers {
    scopes: BTreeMap<ScopeName, ClientScopeId>,
    clients: BTreeMap<ClientIdentifier, ClientId>,
    /// Realm roles and roles of the clients the import overwrites.
    roles: BTreeMap<RoleKey, RoleId>,
    /// Groups whose subgroups are all deleted too.
    groups: BTreeMap<GroupPath, GroupId>,
    identity_providers: BTreeMap<Alias, IdentityProviderId>,
    policies: BTreeMap<PolicyName, Policy>,
    permissions: BTreeMap<PermissionName, AdminPermissionId>,
}

impl Leftovers {
    pub(super) fn of(document: &RealmDocument, snapshot: &Snapshot, policy: ImportPolicy) -> Self {
        match policy.pruning {
            Pruning::Keep => Self::default(),
            Pruning::DeleteImported => Self {
                scopes: scopes(document, snapshot),
                clients: clients(document, snapshot),
                roles: realm_roles(document, snapshot)
                    .into_iter()
                    .chain(client_roles(document, snapshot, policy.strategy))
                    .collect(),
                groups: groups(document, snapshot, policy.strategy),
                identity_providers: identity_providers(document, snapshot),
                policies: policies(document, snapshot),
                permissions: permissions(document, snapshot),
            },
        }
    }

    pub(super) fn keeps_scope(&self, name: &ScopeName) -> bool {
        !self.scopes.contains_key(name)
    }

    pub(super) fn keeps_client(&self, client_id: &ClientIdentifier) -> bool {
        !self.clients.contains_key(client_id)
    }

    /// Whether the role stays: it is not deleted, nor goes with its client.
    pub(super) fn keeps_role(&self, key: &RoleKey) -> bool {
        !self.roles.contains_key(key)
            && key
                .0
                .as_ref()
                .is_none_or(|client| self.keeps_client(client))
    }

    pub(super) fn keeps_group(&self, path: &GroupPath) -> bool {
        !self.groups.contains_key(path)
    }

    pub(super) fn keeps_identity_provider(&self, alias: &Alias) -> bool {
        !self.identity_providers.contains_key(alias)
    }

    pub(super) fn keeps_policy(&self, name: &PolicyName) -> bool {
        !self.policies.contains_key(name)
    }

    pub(super) fn entries(&self) -> Vec<Entry> {
        let scopes = self
            .scopes
            .keys()
            .map(|name| Entry::ClientScope { name: name.clone() });
        let roles = self.roles.keys().map(|(client, name)| Entry::Role {
            client: client.clone(),
            name: name.clone(),
        });
        let clients = self.clients.keys().map(|client_id| Entry::Client {
            client_id: client_id.clone(),
        });
        let groups = self.groups.keys().map(|path| Entry::Group {
            path: display_path(path),
        });
        let identity_providers =
            self.identity_providers
                .keys()
                .map(|alias| Entry::IdentityProvider {
                    alias: alias.clone(),
                });
        let policies = self
            .policies
            .keys()
            .map(|name| Entry::Policy { name: name.clone() });
        let permissions = self
            .permissions
            .keys()
            .map(|name| Entry::Permission { name: name.clone() });
        scopes
            .chain(roles)
            .chain(clients)
            .chain(groups)
            .chain(identity_providers)
            .chain(policies)
            .chain(permissions)
            .collect()
    }

    /// The deletions: permissions, then policies, aggregates before what they combine; then
    /// identity providers with their mappers, groups with their subgroups, clients with their
    /// roles and service accounts, roles and scopes.
    pub(super) fn steps(&self) -> Vec<Step> {
        let permissions = self
            .permissions
            .values()
            .map(|id| Step::DeletePermission(*id));
        let policies = outermost_first(&self.policies)
            .into_iter()
            .map(|id| Step::DeletePolicy(PolicyOwner::Realm, id));
        let identity_providers = self
            .identity_providers
            .values()
            .map(|id| Step::DeleteIdentityProvider(*id));
        let groups = self
            .groups
            .iter()
            .filter(|(path, _)| parent(path).is_none_or(|parent| self.keeps_group(&parent)))
            .map(|(_, id)| Step::DeleteGroup(*id));
        let clients = self.clients.values().map(|id| Step::DeleteClient(*id));
        let roles = self.roles.values().map(|id| Step::DeleteRole(*id));
        let scopes = self.scopes.values().map(|id| Step::DeleteClientScope(*id));
        permissions
            .chain(policies)
            .chain(identity_providers)
            .chain(groups)
            .chain(clients)
            .chain(roles)
            .chain(scopes)
            .collect()
    }
}
