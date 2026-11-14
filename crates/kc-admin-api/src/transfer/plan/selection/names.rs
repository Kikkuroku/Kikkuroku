use std::collections::BTreeMap;

use kc_model::{
    ClientId, ClientIdentifier, PolicyId, PolicyName, RoleContainer, RoleName, UserId, Username,
};

use super::super::ids;
use super::super::leftovers::Leftovers;
use super::super::names::Names;
use crate::transfer::snapshot::Snapshot;

use super::Selection;

impl Selection<'_> {
    /// The realm's entities that stay and the imported ones, by natural key.
    pub(in crate::transfer::plan) fn names(
        &self,
        snapshot: &Snapshot,
        leftovers: &Leftovers,
    ) -> Names {
        let clients: Vec<(ClientIdentifier, ClientId)> = self
            .clients
            .imported
            .iter()
            .map(|(_, client)| {
                let id = snapshot.clients.get(&client.client_id).map_or_else(
                    || ids::client(self.realm, &client.client_id),
                    |held| held.id,
                );
                (client.client_id.clone(), id)
            })
            .collect();
        let scopes = self.scopes.imported.iter().map(|(_, scope)| {
            let id = snapshot
                .scopes
                .get(&scope.name)
                .map_or_else(|| ids::scope(self.realm, &scope.name), |held| held.id);
            (scope.name.clone(), id)
        });
        let role = |client: Option<(&ClientIdentifier, ClientId)>, name: &RoleName| {
            let key = (client.map(|(client_id, _)| client_id.clone()), name.clone());
            let container =
                client.map_or(RoleContainer::Realm, |(_, id)| RoleContainer::Client(id));
            let id = snapshot
                .roles
                .get(&key)
                .map_or_else(|| ids::role(self.realm, container, name), |held| held.id);
            (key, id)
        };
        let realm_roles = self
            .roles
            .imported
            .iter()
            .map(|(_, document)| role(None, &document.name));
        let client_roles = clients
            .iter()
            .zip(&self.client_roles)
            .flat_map(|((client_id, id), roles)| {
                roles
                    .imported
                    .iter()
                    .map(move |(_, document)| role(Some((client_id, *id)), &document.name))
            })
            .collect::<Vec<_>>();
        Names {
            scopes: snapshot
                .scopes
                .iter()
                .filter(|(name, _)| leftovers.keeps_scope(name))
                .map(|(name, scope)| (name.clone(), scope.id))
                .chain(scopes)
                .collect(),
            roles: snapshot
                .roles
                .iter()
                .filter(|(key, _)| leftovers.keeps_role(key))
                .map(|(key, role)| (key.clone(), role.id))
                .chain(realm_roles)
                .chain(client_roles)
                .collect(),
            clients: snapshot
                .clients
                .iter()
                .filter(|(client_id, _)| leftovers.keeps_client(client_id))
                .map(|(client_id, client)| (client_id.clone(), client.id))
                .chain(clients)
                .collect(),
            groups: snapshot
                .groups
                .iter()
                .filter(|(path, _)| leftovers.keeps_group(path))
                .map(|(path, group)| (path.clone(), group.id))
                .chain(
                    self.groups
                        .imported
                        .iter()
                        .map(|input| (input.path.clone(), input.id)),
                )
                .collect(),
            users: self.user_names(snapshot),
            organizations: self.organization_names(snapshot),
            organization_groups: self.organization_group_names(snapshot),
            policies: self.policy_names(snapshot, leftovers),
            identity_providers: self.identity_provider_names(snapshot, leftovers),
        }
    }

    /// The realm's users and the imported ones, by username.
    fn user_names(&self, snapshot: &Snapshot) -> BTreeMap<Username, UserId> {
        snapshot
            .users
            .iter()
            .map(|(username, id)| (username.clone(), *id))
            .chain(
                self.users.imported.iter().map(|(_, user)| {
                    (user.username.clone(), ids::user(self.realm, &user.username))
                }),
            )
            .collect()
    }

    /// The realm's policies that stay and the imported ones, by name.
    fn policy_names(
        &self,
        snapshot: &Snapshot,
        leftovers: &Leftovers,
    ) -> BTreeMap<PolicyName, PolicyId> {
        snapshot
            .policies
            .iter()
            .filter(|(name, _)| leftovers.keeps_policy(name))
            .map(|(name, policy)| (name.clone(), policy.id))
            .chain(self.policies.imported.iter().map(|(_, policy)| {
                let id = snapshot
                    .policies
                    .get(&policy.name)
                    .map_or_else(|| ids::policy(self.realm, &policy.name), |held| held.id);
                (policy.name.clone(), id)
            }))
            .collect()
    }
}
