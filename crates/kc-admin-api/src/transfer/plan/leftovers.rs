use std::collections::{BTreeMap, BTreeSet};

use kc_model::authz::{Policy, PolicyOwner, PolicyRule};
use kc_model::{
    AdminPermissionId, Alias, ClientId, ClientIdentifier, ClientScopeId, GroupId,
    IdentityProviderId, PermissionName, PolicyId, PolicyName, RoleContainer, RoleId, RoleName,
    ScopeName,
};

use super::{Entry, ImportPolicy, ImportStrategy, Pruning, Step, display_path, ids};
use crate::transfer::document::{GroupDocument, RealmDocument};
use crate::transfer::snapshot::{GroupPath, RoleKey, Snapshot};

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

/// The ids of `policies`, each after every aggregate among them that contains it.
fn outermost_first(policies: &BTreeMap<PolicyName, Policy>) -> Vec<PolicyId> {
    let members = |policy: &Policy| -> BTreeSet<PolicyId> {
        match &policy.rule {
            PolicyRule::Aggregate { policies, .. } => policies.clone(),
            _ => BTreeSet::new(),
        }
    };
    let by_id: BTreeMap<PolicyId, BTreeSet<PolicyId>> = policies
        .values()
        .map(|policy| (policy.id, members(policy)))
        .collect();
    let depth = |id: PolicyId| -> usize {
        std::iter::successors(Some(BTreeSet::from([id])), |level| {
            let containers: BTreeSet<PolicyId> = by_id
                .iter()
                .filter(|(_, members)| !members.is_disjoint(level))
                .map(|(container, _)| *container)
                .collect();
            (!containers.is_empty()).then_some(containers)
        })
        .take(by_id.len().saturating_add(1))
        .count()
    };
    let ordered: BTreeSet<(usize, PolicyId)> = by_id.keys().map(|id| (depth(*id), *id)).collect();
    ordered.into_iter().map(|(_, id)| id).collect()
}

/// Policies an import created and the document leaves out.
fn policies(document: &RealmDocument, snapshot: &Snapshot) -> BTreeMap<PolicyName, Policy> {
    let named: BTreeSet<&PolicyName> = document.policies.iter().map(|p| &p.name).collect();
    snapshot
        .policies
        .values()
        .filter(|policy| policy.id == ids::policy(snapshot.realm.id, &policy.name))
        .filter(|policy| !named.contains(&policy.name))
        .map(|policy| (policy.name.clone(), policy.clone()))
        .collect()
}

/// Identity providers an import created and the document leaves out.
fn identity_providers(
    document: &RealmDocument,
    snapshot: &Snapshot,
) -> BTreeMap<Alias, IdentityProviderId> {
    let named: BTreeSet<&Alias> = document
        .identity_providers
        .iter()
        .map(|provider| &provider.alias)
        .collect();
    snapshot
        .identity_providers
        .values()
        .filter(|provider| {
            provider.id == ids::identity_provider(snapshot.realm.id, &provider.alias)
        })
        .filter(|provider| !named.contains(&provider.alias))
        .map(|provider| (provider.alias.clone(), provider.id))
        .collect()
}

/// Permissions an import created and the document leaves out.
fn permissions(
    document: &RealmDocument,
    snapshot: &Snapshot,
) -> BTreeMap<PermissionName, AdminPermissionId> {
    let named: BTreeSet<&PermissionName> = document.permissions.iter().map(|p| &p.name).collect();
    snapshot
        .permissions
        .values()
        .filter(|permission| permission.id == ids::permission(snapshot.realm.id, &permission.name))
        .filter(|permission| !named.contains(&permission.name))
        .map(|permission| (permission.name.clone(), permission.id))
        .collect()
}

fn scopes(document: &RealmDocument, snapshot: &Snapshot) -> BTreeMap<ScopeName, ClientScopeId> {
    let named: BTreeSet<&ScopeName> = document.client_scopes.iter().map(|s| &s.name).collect();
    snapshot
        .scopes
        .values()
        .filter(|scope| scope.id == ids::scope(snapshot.realm.id, &scope.name))
        .filter(|scope| !named.contains(&scope.name))
        .map(|scope| (scope.name.clone(), scope.id))
        .collect()
}

fn clients(document: &RealmDocument, snapshot: &Snapshot) -> BTreeMap<ClientIdentifier, ClientId> {
    let named: BTreeSet<&ClientIdentifier> =
        document.clients.iter().map(|c| &c.client_id).collect();
    snapshot
        .clients
        .values()
        .filter(|client| client.id == ids::client(snapshot.realm.id, &client.client_id))
        .filter(|client| !named.contains(&client.client_id))
        .map(|client| (client.client_id.clone(), client.id))
        .collect()
}

fn realm_roles(document: &RealmDocument, snapshot: &Snapshot) -> BTreeMap<RoleKey, RoleId> {
    let named: BTreeSet<RoleKey> = document
        .roles
        .iter()
        .map(|role| (None, role.name.clone()))
        .collect();
    snapshot
        .roles
        .iter()
        .filter(|(key, _)| key.0.is_none() && !named.contains(key))
        .filter(|(key, role)| role.id == ids::role(snapshot.realm.id, RoleContainer::Realm, &key.1))
        .map(|(key, role)| (key.clone(), role.id))
        .collect()
}

/// Roles of the clients the import overwrites; a skipped client keeps all of its roles.
fn client_roles(
    document: &RealmDocument,
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> BTreeMap<RoleKey, RoleId> {
    if strategy != ImportStrategy::Overwrite {
        return BTreeMap::new();
    }
    let overwritten: BTreeMap<&ClientIdentifier, (ClientId, BTreeSet<&RoleName>)> = document
        .clients
        .iter()
        .filter_map(|named| {
            let client = snapshot.clients.get(&named.client_id)?;
            let roles = named.roles.iter().map(|role| &role.name).collect();
            Some((&named.client_id, (client.id, roles)))
        })
        .collect();
    snapshot
        .roles
        .iter()
        .filter_map(|((client, name), role)| {
            let (owner, named) = overwritten.get(client.as_ref()?)?;
            let imported =
                role.id == ids::role(snapshot.realm.id, RoleContainer::Client(*owner), name);
            (imported && !named.contains(name)).then(|| ((client.clone(), name.clone()), role.id))
        })
        .collect()
}

/// Imported groups left out of the document, unless below a group the import skips or above a
/// group that stays.
fn groups(
    document: &RealmDocument,
    snapshot: &Snapshot,
    strategy: ImportStrategy,
) -> BTreeMap<GroupPath, GroupId> {
    let named: BTreeSet<GroupPath> = paths(&document.groups, &GroupPath::new());
    let skipped: BTreeSet<&GroupPath> = if strategy == ImportStrategy::Skip {
        named
            .iter()
            .filter(|path| snapshot.groups.contains_key(*path))
            .collect()
    } else {
        BTreeSet::new()
    };
    let below_skipped = |path: &GroupPath| {
        (1..path.len()).any(|depth| {
            path.get(..depth)
                .is_some_and(|ancestor| skipped.contains(&ancestor.to_vec()))
        })
    };
    let candidates: BTreeMap<&GroupPath, GroupId> = snapshot
        .groups
        .iter()
        .filter(|(path, group)| {
            group.id == ids::group(snapshot.realm.id, None, group.parent_id, &group.name)
                && !named.contains(*path)
                && !below_skipped(path)
        })
        .map(|(path, group)| (path, group.id))
        .collect();
    candidates
        .iter()
        .filter(|(path, _)| {
            snapshot
                .groups
                .keys()
                .filter(|other| other.len() > path.len() && other.starts_with(path))
                .all(|below| candidates.contains_key(below))
        })
        .map(|(path, id)| ((*path).clone(), *id))
        .collect()
}

/// Every path of the tree `groups` below `parent`.
fn paths(groups: &[GroupDocument], parent: &GroupPath) -> BTreeSet<GroupPath> {
    groups
        .iter()
        .flat_map(|group| {
            let path: GroupPath = parent.iter().cloned().chain([group.name.clone()]).collect();
            let below = paths(&group.sub_groups, &path);
            [path].into_iter().chain(below)
        })
        .collect()
}

fn parent(path: &GroupPath) -> Option<GroupPath> {
    path.split_last()
        .map(|(_, parent)| parent.to_vec())
        .filter(|parent| !parent.is_empty())
}
