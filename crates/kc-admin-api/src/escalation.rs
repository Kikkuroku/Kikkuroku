//! Guards against admins handing out more than they hold. Roles of `realm-management` reach
//! users and groups, themselves or through composites, only through realm admins and admins
//! holding them; and an admin manages only users whose admin roles they hold too. They apply
//! whatever authorized the request: roles or fine-grained permissions.

use std::collections::BTreeSet;

use kc_core::{effective_roles, expand_roles, group_roles};
use kc_model::{GroupId, RealmContext, RoleContainer, RoleId, UserId};
use kc_storage::TenantTransaction;

use crate::auth::bearer::management_client_id;
use crate::auth::{AdminAction, AdminActor, AdminArea, AdminRole, AdminTarget};
use crate::error::AdminError;
use crate::request::AdminRequest;
use crate::violation::Refusal;

/// Whether `actor` administers `realm` as a whole.
pub(crate) fn administers(actor: &AdminActor, realm: RealmContext) -> bool {
    actor.roles.contains(&AdminRole::RealmAdmin) && actor.reaches(&AdminTarget::Realm(realm))
}

/// Whether `actor` holds every admin role among `roles` (expanded through composites).
async fn holds_admin_roles(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    actor: &AdminActor,
    roles: BTreeSet<RoleId>,
) -> Result<bool, AdminError> {
    if administers(actor, realm) || roles.is_empty() {
        return Ok(true);
    }
    let Some(management) = tx
        .clients()
        .get_by_client_id(realm, &management_client_id())
        .await?
    else {
        return Ok(true);
    };
    let carried = expand_roles(tx, realm, roles).await?;
    Ok(tx
        .roles()
        .get_many(realm, &carried)
        .await?
        .iter()
        .filter(|role| role.container == RoleContainer::Client(management.id))
        .all(|role| {
            AdminRole::parse(role.name.as_str()).is_some_and(|admin| actor.roles.contains(&admin))
        }))
}

/// Fails with 403 unless `actor` may hand out `roles`, or take them away: map them to users or
/// groups, or make them composites.
pub(crate) async fn may_hand_out(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    actor: &AdminActor,
    roles: BTreeSet<RoleId>,
) -> Result<(), AdminError> {
    if holds_admin_roles(tx, realm, actor, roles).await? {
        Ok(())
    } else {
        Err(AdminError::forbidden(&Refusal::AdminRoleNotHeld))
    }
}

/// Fails with 403 unless `actor` may hand out what members get from `groups`: their role
/// mappings and those of their ancestors.
pub(crate) async fn may_hand_out_groups(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    actor: &AdminActor,
    groups: BTreeSet<GroupId>,
) -> Result<(), AdminError> {
    let roles = group_roles(tx, realm, groups).await?;
    may_hand_out(tx, realm, actor, roles).await
}

/// Fails with 403 unless `actor` holds every admin role `user` holds: no managing superiors.
pub(crate) async fn may_manage(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    actor: &AdminActor,
    user: UserId,
) -> Result<(), AdminError> {
    let held = effective_roles(tx, realm, user).await?;
    if holds_admin_roles(tx, realm, actor, held).await? {
        Ok(())
    } else {
        Err(AdminError::forbidden(&Refusal::Superior))
    }
}

/// The guards an authorized request on `target` is subject to.
pub(crate) async fn check(
    tx: &dyn TenantTransaction,
    actor: &AdminActor,
    actions: &[AdminAction],
    target: &AdminTarget,
) -> Result<(), AdminError> {
    match *target {
        AdminTarget::User { realm, user }
            if actions.iter().any(|action| {
                matches!(
                    action,
                    AdminAction::Manage(AdminArea::Users)
                        | AdminAction::MapRoles
                        | AdminAction::ManageMembership
                )
            }) =>
        {
            may_manage(tx, realm, actor, user).await
        }
        _ => Ok(()),
    }
}

impl<P> AdminRequest<P> {
    /// [`may_hand_out`] for the request's actor in its realm.
    pub(crate) async fn may_hand_out(
        &self,
        roles: impl IntoIterator<Item = RoleId>,
    ) -> Result<(), AdminError> {
        may_hand_out(
            self.tx.as_ref(),
            self.context(),
            &self.actor,
            roles.into_iter().collect(),
        )
        .await
    }

    /// [`may_hand_out_groups`] for the request's actor in its realm.
    pub(crate) async fn may_hand_out_groups(
        &self,
        groups: impl IntoIterator<Item = GroupId>,
    ) -> Result<(), AdminError> {
        may_hand_out_groups(
            self.tx.as_ref(),
            self.context(),
            &self.actor,
            groups.into_iter().collect(),
        )
        .await
    }
}
