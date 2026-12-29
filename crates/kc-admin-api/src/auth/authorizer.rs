use async_trait::async_trait;
use kc_authz::{AccessRequest, AdminPermissions, Decision};
use kc_model::authz::{ClientAccess, GroupAccess, OrganizationAccess, UserAccess};
use kc_model::{ClientId, GroupId, OrganizationId, RealmContext, UserId};

use super::{
    AdminAction, AdminActor, AdminArea, AdminAuthorizer, AdminTarget, AuthorizationContext, Denied,
};
use crate::error::AdminError;
use crate::supervision;

/// Grants an action when the target lies within the actor's reach and one of its admin roles
/// covers the action, or when the target is an organization the actor administers as a member.
#[derive(Debug, Clone, Copy, Default)]
pub struct RoleAuthorizer;

impl RoleAuthorizer {
    pub fn decide(
        actor: &AdminActor,
        action: AdminAction,
        target: &AdminTarget,
    ) -> Result<(), Denied> {
        let by_role = actor.reaches(target) && actor.roles.iter().any(|role| role.grants(action));
        (by_role || actor.administers(target, action))
            .then_some(())
            .ok_or(Denied::new(action))
    }
}

#[async_trait]
impl AdminAuthorizer for RoleAuthorizer {
    async fn authorize(
        &self,
        actor: &AdminActor,
        action: AdminAction,
        target: &AdminTarget,
        _: AuthorizationContext<'_>,
    ) -> Result<(), AdminError> {
        Ok(Self::decide(actor, action, target)?)
    }
}

/// Grants what [`RoleAuthorizer`] grants, and otherwise what the fine-grained admin permissions
/// of the target's realm permit the actor on one user, group, client or organization; only
/// actors of that realm hold permissions there, and on users only when they supervise every role
/// the user holds.
#[derive(Debug, Clone, Copy, Default)]
pub struct PermissionAuthorizer;

/// The entity a permission may grant an action on, and the access it would need.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    User(UserId, UserAccess),
    Group(GroupId, GroupAccess),
    Client(ClientId, ClientAccess),
    Organization(OrganizationId, OrganizationAccess),
}

impl Asked {
    /// What `action` on `target` asks of a permission, if a permission can grant it.
    const fn of(action: AdminAction, target: &AdminTarget) -> Option<Self> {
        match (action, *target) {
            (AdminAction::View(AdminArea::Users), AdminTarget::User { user, .. }) => {
                Some(Self::User(user, UserAccess::View))
            }
            (AdminAction::Manage(AdminArea::Users), AdminTarget::User { user, .. }) => {
                Some(Self::User(user, UserAccess::Manage))
            }
            (AdminAction::MapRoles, AdminTarget::User { user, .. }) => {
                Some(Self::User(user, UserAccess::MapRoles))
            }
            (AdminAction::ManageMembership, AdminTarget::User { user, .. }) => {
                Some(Self::User(user, UserAccess::ManageGroupMembership))
            }
            (
                AdminAction::Manage(AdminArea::Users) | AdminAction::MapRoles,
                AdminTarget::Group { group, .. },
            ) => Some(Self::Group(group, GroupAccess::Manage)),
            (AdminAction::ManageMembership, AdminTarget::Group { group, .. }) => {
                Some(Self::Group(group, GroupAccess::ManageMembership))
            }
            (AdminAction::View(AdminArea::Users), AdminTarget::Group { group, .. }) => {
                Some(Self::Group(group, GroupAccess::View))
            }
            (AdminAction::View(AdminArea::Clients), AdminTarget::Client { client, .. }) => {
                Some(Self::Client(client, ClientAccess::View))
            }
            (AdminAction::Manage(AdminArea::Clients), AdminTarget::Client { client, .. }) => {
                Some(Self::Client(client, ClientAccess::Manage))
            }
            (
                AdminAction::View(AdminArea::Organizations),
                AdminTarget::Organization { organization, .. },
            ) => Some(Self::Organization(organization, OrganizationAccess::View)),
            (
                AdminAction::Manage(AdminArea::Organizations),
                AdminTarget::Organization { organization, .. },
            ) => Some(Self::Organization(organization, OrganizationAccess::Manage)),
            _ => None,
        }
    }

    /// Fails unless `actor` supervises what it asks about: every role a user holds.
    async fn supervised(
        self,
        actor: &AdminActor,
        realm: RealmContext,
        context: AuthorizationContext<'_>,
    ) -> Result<(), AdminError> {
        match self {
            Self::User(user, _) => supervision::may_act_on(context.facts, actor, realm, user).await,
            Self::Group(..) | Self::Client(..) | Self::Organization(..) => Ok(()),
        }
    }

    async fn request(
        self,
        realm: RealmContext,
        context: AuthorizationContext<'_>,
    ) -> Result<AccessRequest, AdminError> {
        Ok(match self {
            Self::User(user, access) => AccessRequest::User {
                user,
                lineage: context.facts.lineage(realm, user).await?,
                access,
            },
            Self::Group(group, access) => AccessRequest::Group {
                group,
                ancestors: context.facts.ancestors(realm, group).await?,
                access,
            },
            Self::Client(client, access) => AccessRequest::Client { client, access },
            Self::Organization(organization, access) => AccessRequest::Organization {
                organization,
                access,
            },
        })
    }
}

impl PermissionAuthorizer {
    /// Whether the permissions of `realm` permit `asked` to `actor`.
    async fn permits(
        actor: &AdminActor,
        realm: RealmContext,
        asked: Asked,
        context: AuthorizationContext<'_>,
    ) -> Result<bool, AdminError> {
        let (policies, permissions) = context.facts.admin_permissions(realm).await?;
        if permissions.is_empty() {
            return Ok(false);
        }
        let Ok(permissions) = AdminPermissions::compile(&policies, permissions) else {
            tracing::warn!(realm = %realm.realm_id(), "admin permissions do not compile");
            return Ok(false);
        };
        let identity = context
            .facts
            .identity(realm, actor.user_id, Some(actor.client_id), context.at)
            .await?;
        let request = asked.request(realm, context).await?;
        Ok(permissions.decide(&identity, &request) == Some(Decision::Permit))
    }
}

#[async_trait]
impl AdminAuthorizer for PermissionAuthorizer {
    async fn authorize(
        &self,
        actor: &AdminActor,
        action: AdminAction,
        target: &AdminTarget,
        context: AuthorizationContext<'_>,
    ) -> Result<(), AdminError> {
        let Err(denied) = RoleAuthorizer::decide(actor, action, target) else {
            return Ok(());
        };
        let fine_grained = target
            .realm()
            .filter(|realm| *realm == actor.realm)
            .zip(Asked::of(action, target));
        match fine_grained {
            Some((realm, asked)) if Self::permits(actor, realm, asked, context).await? => {
                asked.supervised(actor, realm, context).await
            }
            _ => Err(denied.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use kc_model::{
        ClientId, OrganizationAdmin, OrganizationId, RealmId, TenantContext, TenantId, UserId,
    };

    use super::*;
    use crate::auth::{AdminArea, AdminRole, Reach};

    fn actor(reach: Reach, roles: impl IntoIterator<Item = AdminRole>) -> AdminActor {
        AdminActor {
            realm: TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            reach,
            user_id: UserId::generate(),
            client_id: ClientId::generate(),
            roles: roles.into_iter().collect(),
            organizations: BTreeMap::new(),
            ip_address: None,
            pending_step_up: None,
            authenticated_at: None,
            session: None,
        }
    }

    const VIEW_USERS: AdminAction = AdminAction::View(AdminArea::Users);

    #[test]
    fn realm_admins_reach_their_realm_only() {
        let admin = actor(Reach::Realm, [AdminRole::RealmAdmin]);
        let own = AdminTarget::Realm(admin.realm);
        let sibling = AdminTarget::Realm(admin.realm.tenant().realm(RealmId::generate()));
        assert!(RoleAuthorizer::decide(&admin, VIEW_USERS, &own).is_ok());
        assert_eq!(
            RoleAuthorizer::decide(&admin, VIEW_USERS, &sibling),
            Err(Denied::new(VIEW_USERS))
        );
    }

    #[test]
    fn tenant_admins_reach_every_realm_of_their_tenant() {
        let admin = actor(Reach::Tenant, [AdminRole::Manage(AdminArea::Users)]);
        let sibling = AdminTarget::Realm(admin.realm.tenant().realm(RealmId::generate()));
        let foreign =
            AdminTarget::Realm(TenantContext::new(TenantId::generate()).realm(RealmId::generate()));
        assert!(RoleAuthorizer::decide(&admin, VIEW_USERS, &sibling).is_ok());
        assert!(RoleAuthorizer::decide(&admin, VIEW_USERS, &foreign).is_err());
        let operator = AdminActor {
            reach: Reach::AllTenants,
            ..admin
        };
        assert!(RoleAuthorizer::decide(&operator, VIEW_USERS, &foreign).is_ok());
    }

    #[test]
    fn only_tenant_and_system_admins_reach_a_tenant() {
        const MANAGE_REALMS: AdminAction = AdminAction::Manage(AdminArea::Realms);
        let realm_admin = actor(Reach::Realm, [AdminRole::RealmAdmin]);
        let own_tenant = AdminTarget::Tenant(realm_admin.realm.tenant());
        assert!(RoleAuthorizer::decide(&realm_admin, MANAGE_REALMS, &own_tenant).is_err());
        let tenant_admin = AdminActor {
            reach: Reach::Tenant,
            ..realm_admin.clone()
        };
        assert!(RoleAuthorizer::decide(&tenant_admin, MANAGE_REALMS, &own_tenant).is_ok());
        let other = AdminTarget::Tenant(TenantContext::new(TenantId::generate()));
        assert!(RoleAuthorizer::decide(&tenant_admin, MANAGE_REALMS, &other).is_err());
        let user_admin = AdminActor {
            reach: Reach::Tenant,
            roles: BTreeSet::from([AdminRole::Manage(AdminArea::Users)]),
            ..realm_admin
        };
        assert!(RoleAuthorizer::decide(&user_admin, MANAGE_REALMS, &own_tenant).is_err());
    }

    #[test]
    fn only_operators_reach_the_installation() {
        const MANAGE_TENANTS: AdminAction = AdminAction::Manage(AdminArea::Tenants);
        let installation = AdminTarget::Installation;
        let tenant_admin = actor(Reach::Tenant, [AdminRole::RealmAdmin]);
        assert!(RoleAuthorizer::decide(&tenant_admin, MANAGE_TENANTS, &installation).is_err());
        let operator = AdminActor {
            reach: Reach::AllTenants,
            roles: BTreeSet::from([AdminRole::Manage(AdminArea::Tenants)]),
            ..tenant_admin
        };
        assert!(RoleAuthorizer::decide(&operator, MANAGE_TENANTS, &installation).is_ok());
        let realm_operator = AdminActor {
            roles: BTreeSet::from([AdminRole::Manage(AdminArea::Realms)]),
            ..operator
        };
        assert!(RoleAuthorizer::decide(&realm_operator, MANAGE_TENANTS, &installation).is_err());
    }

    #[test]
    fn roles_must_cover_the_action() {
        let viewer = actor(Reach::Realm, [AdminRole::View(AdminArea::Clients)]);
        let target = AdminTarget::Realm(viewer.realm);
        assert!(RoleAuthorizer::decide(&viewer, VIEW_USERS, &target).is_err());
        assert!(
            RoleAuthorizer::decide(&viewer, AdminAction::View(AdminArea::Clients), &target).is_ok()
        );
        assert!(
            RoleAuthorizer::decide(&viewer, AdminAction::Manage(AdminArea::Clients), &target)
                .is_err()
        );
        let nobody = actor(Reach::AllTenants, BTreeSet::new());
        assert!(
            RoleAuthorizer::decide(&nobody, VIEW_USERS, &AdminTarget::Realm(nobody.realm)).is_err()
        );
    }

    #[test]
    fn organization_admins_act_on_their_organization_only() {
        const VIEW: AdminAction = AdminAction::View(AdminArea::Organizations);
        const MANAGE: AdminAction = AdminAction::Manage(AdminArea::Organizations);
        let (acme, globex) = (OrganizationId::generate(), OrganizationId::generate());
        let member = AdminActor {
            organizations: BTreeMap::from([
                (acme, OrganizationAdmin::Manage),
                (globex, OrganizationAdmin::View),
            ]),
            ..actor(Reach::Realm, [])
        };
        let realm = AdminTarget::Realm(member.realm);
        let organization = |id| realm.organization(id).unwrap();
        assert!(RoleAuthorizer::decide(&member, MANAGE, &organization(acme)).is_ok());
        assert!(RoleAuthorizer::decide(&member, VIEW, &organization(globex)).is_ok());
        assert!(RoleAuthorizer::decide(&member, MANAGE, &organization(globex)).is_err());
        let other = OrganizationId::generate();
        assert!(RoleAuthorizer::decide(&member, VIEW, &organization(other)).is_err());
        assert!(RoleAuthorizer::decide(&member, VIEW, &realm).is_err());
        let users = AdminAction::Manage(AdminArea::Users);
        assert!(RoleAuthorizer::decide(&member, users, &organization(acme)).is_err());
        let elsewhere = AdminTarget::Realm(member.realm.tenant().realm(RealmId::generate()))
            .organization(acme)
            .unwrap();
        assert!(RoleAuthorizer::decide(&member, VIEW, &elsewhere).is_err());

        let organization_manager =
            actor(Reach::Realm, [AdminRole::Manage(AdminArea::Organizations)]);
        let any = AdminTarget::Realm(organization_manager.realm)
            .organization(other)
            .unwrap();
        assert!(RoleAuthorizer::decide(&organization_manager, MANAGE, &any).is_ok());
        assert!(RoleAuthorizer::decide(&organization_manager, users, &any).is_err());
    }
}
