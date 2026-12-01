//! Administrative power that comes from no role of `realm-management`: administering an
//! organization as one of its members, and being whom a fine-grained admin permission is for.
//! The escalation guards treat it like admin roles: an admin manages only users whose power
//! they hold too, and hands out the roles and groups a permission's policies name only when
//! they hold what the permission grants.

mod names;
mod power;

use std::collections::BTreeSet;

use kc_authz::{AdminPermissions, Identity};
use kc_core::AuthorizationFacts;
use kc_model::authz::{AdminPermission, Effect, Policy};
use kc_model::{AdminPermissionId, GroupId, RealmContext, RoleId, Timestamp, UserId};

use self::names::Names;
pub(crate) use self::power::covers_organizations;
use self::power::{amounts_to, holds};
use crate::auth::{AdminActor, AdminTarget};
use crate::error::AdminError;

/// The granting permissions of a realm whose power an actor lacks: no role of the actor
/// covers what they grant, and they do not apply to the actor.
pub(crate) struct Beyond {
    policies: Vec<Policy>,
    compiled: AdminPermissions,
    permissions: Vec<AdminPermission>,
}

impl Beyond {
    /// `None` when `actor` lacks the power of no permission of `realm`. Permissions that do
    /// not compile grant nothing.
    pub(crate) async fn of(
        facts: &dyn AuthorizationFacts,
        realm: RealmContext,
        actor: &AdminActor,
        now: Timestamp,
    ) -> Result<Option<Self>, AdminError> {
        let (policies, permissions) = facts.admin_permissions(realm).await?;
        let scope = AdminTarget::Realm(realm);
        let lacked: Vec<AdminPermission> = permissions
            .iter()
            .filter(|permission| permission.effect == Effect::Permit)
            .filter(|permission| !holds(actor, amounts_to(&permission.grant), &scope))
            .cloned()
            .collect();
        if lacked.is_empty() {
            return Ok(None);
        }
        let Ok(compiled) = AdminPermissions::compile(&policies, permissions) else {
            return Ok(None);
        };
        let own: BTreeSet<AdminPermissionId> = if actor.realm == realm {
            let identity = facts
                .identity(realm, actor.user_id, Some(actor.client_id), now)
                .await?;
            applying(&compiled, &identity)
        } else {
            BTreeSet::new()
        };
        let permissions: Vec<AdminPermission> = lacked
            .into_iter()
            .filter(|permission| !own.contains(&permission.id))
            .collect();
        Ok((!permissions.is_empty()).then_some(Self {
            policies,
            compiled,
            permissions,
        }))
    }

    fn names(&self) -> Names {
        Names::of(
            &self.policies,
            self.permissions
                .iter()
                .flat_map(|permission| permission.policies.iter().copied())
                .collect(),
        )
    }

    /// Whether one of the permissions applies to `user`, through whichever client and with
    /// whichever client scopes their policies name.
    pub(crate) async fn applies_to(
        &self,
        facts: &dyn AuthorizationFacts,
        realm: RealmContext,
        user: UserId,
        now: Timestamp,
    ) -> Result<bool, AdminError> {
        let names = self.names();
        let stored = facts
            .identity(realm, user, None, now)
            .await?
            .with_scopes(names.client_scopes.iter().copied());
        let lacked: BTreeSet<AdminPermissionId> =
            self.permissions.iter().map(|found| found.id).collect();
        let through_clients = names
            .clients
            .iter()
            .map(|client| stored.clone().with_client(*client));
        Ok(std::iter::once(stored.clone())
            .chain(through_clients)
            .any(|identity| !applying(&self.compiled, &identity).is_disjoint(&lacked)))
    }

    /// Whether the policies of one of the permissions name one of `roles`.
    pub(crate) fn names_roles(&self, roles: &BTreeSet<RoleId>) -> bool {
        !self.names().roles.is_disjoint(roles)
    }

    /// Whether the policies of one of the permissions select the members of one of `groups`,
    /// each given with its ancestors.
    pub(crate) fn names_groups(&self, groups: &[(GroupId, Vec<GroupId>)]) -> bool {
        let names = self.names();
        groups.iter().any(|(group, ancestors)| {
            names.groups.contains(group)
                || ancestors
                    .iter()
                    .any(|ancestor| names.subtrees.contains(ancestor))
        })
    }
}

/// The granting permissions among `permissions` that apply to `identity`.
fn applying(permissions: &AdminPermissions, identity: &Identity) -> BTreeSet<AdminPermissionId> {
    permissions
        .applying_to(identity)
        .permissions()
        .filter(|permission| permission.effect == Effect::Permit)
        .map(|permission| permission.id)
        .collect()
}
