//! Guards against admins handing out more than they hold. Roles of `realm-management` reach
//! users and groups, themselves or through composites, only through realm admins and admins
//! holding them; an admin manages only users, and clients whose service accounts, hold admin
//! roles the admin holds too; and some changes that let a lesser admin take over accounts are
//! for realm admins only. They apply whatever authorized the request: roles or fine-grained
//! permissions.

use std::collections::BTreeSet;

use kc_core::{effective_roles, expand_roles, group_roles};
use kc_model::{ClientId, GroupId, RealmContext, RoleContainer, RoleId, UserId};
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

/// Fails with 403 unless `actor` holds every admin role the service account of `client`
/// holds: managing a client sets its credentials, which sign in as its service account.
async fn may_manage_client(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    actor: &AdminActor,
    client: ClientId,
) -> Result<(), AdminError> {
    match tx.users().get_service_account(realm, client).await? {
        Some(account) => may_manage(tx, realm, actor, account.id).await,
        None => Ok(()),
    }
}

/// Fails with 403 unless `actor` administers `realm` as a whole.
pub(crate) fn only_realm_admins(actor: &AdminActor, realm: RealmContext) -> Result<(), AdminError> {
    if administers(actor, realm) {
        Ok(())
    } else {
        Err(AdminError::forbidden(&Refusal::RealmAdminOnly))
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
        AdminTarget::Client { realm, client }
            if actions.contains(&AdminAction::Manage(AdminArea::Clients)) =>
        {
            may_manage_client(tx, realm, actor, client).await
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

    /// [`may_manage`] for the request's actor in its realm.
    pub(crate) async fn may_manage(&self, user: UserId) -> Result<(), AdminError> {
        may_manage(self.tx.as_ref(), self.context(), &self.actor, user).await
    }

    /// [`only_realm_admins`] for the request's actor in its realm.
    pub(crate) fn only_realm_admins(&self) -> Result<(), AdminError> {
        only_realm_admins(&self.actor, self.context())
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
