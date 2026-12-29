//! Guards against admins handing out more than they hold. Roles of `realm-management` reach
//! users and groups, themselves or through composites, only through realm admins and admins
//! holding them; an admin manages only users, and clients whose service accounts, hold admin
//! roles the admin holds too; and some changes that let a lesser admin take over accounts are
//! for realm admins only. Power that comes from no role (see [`crate::delegation`]) is guarded
//! alike. They apply whatever authorized the request: roles or fine-grained permissions.

mod hand_out;
mod requests;

use std::collections::BTreeSet;

use kc_core::{StoredFacts, effective_roles, expand_roles};
use kc_model::{ClientId, RealmContext, RoleContainer, RoleId, Timestamp, UserId};
use kc_storage::TenantTransaction;

use crate::admin_scope::reaches_admin_api;
use crate::auth::bearer::management_client_id;
use crate::auth::{AdminAction, AdminActor, AdminArea, AdminRole, AdminTarget};
use crate::delegation::{Beyond, covers_organizations};
use crate::error::AdminError;
use crate::supervision::may_act_on;
use crate::violation::Refusal;

pub(crate) use self::hand_out::{may_hand_out, may_hand_out_groups};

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

/// The fine-grained permissions of `realm` whose power `actor` lacks, if any.
async fn beyond(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    actor: &AdminActor,
    now: Timestamp,
) -> Result<Option<Beyond>, AdminError> {
    if administers(actor, realm) {
        return Ok(None);
    }
    Beyond::of(&StoredFacts(tx), realm, actor, now).await
}

/// Fails with 403 unless `actor` holds every admin role `user` holds, and what `user`
/// administers without one: no managing superiors.
pub(crate) async fn may_manage(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    actor: &AdminActor,
    user: UserId,
    now: Timestamp,
) -> Result<(), AdminError> {
    if administers(actor, realm) {
        return Ok(());
    }
    let held = effective_roles(tx, realm, user).await?;
    let by_permissions = match beyond(tx, realm, actor, now).await? {
        Some(beyond) => {
            beyond
                .applies_to(&StoredFacts(tx), realm, user, now)
                .await?
        }
        None => false,
    };
    if !by_permissions
        && holds_admin_roles(tx, realm, actor, held).await?
        && covers_organizations(tx, realm, actor, user).await?
    {
        Ok(())
    } else {
        Err(AdminError::forbidden(&Refusal::Superior))
    }
}

/// Fails with 403 unless `actor` may act as `user`: they supervise every role the user holds,
/// and hold what the user administers without a role. Roles are supervised within a realm, so
/// an actor of another realm acts only as users without roles, unless they administer the
/// user's realm as a whole.
pub(crate) async fn may_impersonate(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    actor: &AdminActor,
    user: UserId,
    now: Timestamp,
) -> Result<(), AdminError> {
    let administers = administers(actor, realm);
    let facts = StoredFacts(tx);
    if !administers || actor.realm == realm {
        may_act_on(&facts, actor, realm, user).await?;
    }
    let by_permissions = match beyond(tx, realm, actor, now).await? {
        Some(beyond) => beyond.applies_to(&facts, realm, user, now).await?,
        None => false,
    };
    if administers || (!by_permissions && covers_organizations(tx, realm, actor, user).await?) {
        Ok(())
    } else {
        Err(AdminError::forbidden(&Refusal::Superior))
    }
}

/// Fails with 403 unless `actor` holds every admin role the service account of `client`
/// holds: managing a client sets its credentials, which sign in as its service account. A
/// client whose tokens reach the admin API is for realm admins: whoever changes where it
/// answers collects the roles of every administrator signing in to it.
async fn may_manage_client(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    actor: &AdminActor,
    client: ClientId,
    now: Timestamp,
) -> Result<(), AdminError> {
    let reaches = tx
        .clients()
        .get(realm, client)
        .await?
        .is_some_and(|client| reaches_admin_api(&client));
    if reaches {
        only_realm_admins(actor, realm)?;
    }
    match tx.users().get_service_account(realm, client).await? {
        Some(account) => may_manage(tx, realm, actor, account.id, now).await,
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
    now: Timestamp,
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
            may_manage(tx, realm, actor, user, now).await
        }
        AdminTarget::Client { realm, client }
            if actions.contains(&AdminAction::Manage(AdminArea::Clients)) =>
        {
            may_manage_client(tx, realm, actor, client, now).await
        }
        _ => Ok(()),
    }
}
