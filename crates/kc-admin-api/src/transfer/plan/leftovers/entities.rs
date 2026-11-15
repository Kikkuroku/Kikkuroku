use std::collections::{BTreeMap, BTreeSet};

use kc_model::authz::{Policy, PolicyRule};
use kc_model::{
    AdminPermissionId, Alias, ClientId, ClientIdentifier, ClientScopeId, IdentityProviderId,
    PermissionName, PolicyId, PolicyName, RoleContainer, RoleId, ScopeName,
};

use super::super::ids;
use crate::transfer::document::RealmDocument;
use crate::transfer::snapshot::{RoleKey, Snapshot};

/// The ids of `policies`, each after every aggregate among them that contains it.
pub(super) fn outermost_first(policies: &BTreeMap<PolicyName, Policy>) -> Vec<PolicyId> {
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
pub(super) fn policies(
    document: &RealmDocument,
    snapshot: &Snapshot,
) -> BTreeMap<PolicyName, Policy> {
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
pub(super) fn identity_providers(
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
pub(super) fn permissions(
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

pub(super) fn scopes(
    document: &RealmDocument,
    snapshot: &Snapshot,
) -> BTreeMap<ScopeName, ClientScopeId> {
    let named: BTreeSet<&ScopeName> = document.client_scopes.iter().map(|s| &s.name).collect();
    snapshot
        .scopes
        .values()
        .filter(|scope| scope.id == ids::scope(snapshot.realm.id, &scope.name))
        .filter(|scope| !named.contains(&scope.name))
        .map(|scope| (scope.name.clone(), scope.id))
        .collect()
}

pub(super) fn clients(
    document: &RealmDocument,
    snapshot: &Snapshot,
) -> BTreeMap<ClientIdentifier, ClientId> {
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

pub(super) fn realm_roles(
    document: &RealmDocument,
    snapshot: &Snapshot,
) -> BTreeMap<RoleKey, RoleId> {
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
