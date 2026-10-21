use async_trait::async_trait;

use super::{AdminAction, AdminActor, AdminAuthorizer, AdminTarget, Denied};

/// Grants an action when the target lies within the actor's reach and one of its admin roles
/// covers the action.
#[derive(Debug, Clone, Copy, Default)]
pub struct RoleAuthorizer;

impl RoleAuthorizer {
    pub fn decide(
        actor: &AdminActor,
        action: AdminAction,
        target: &AdminTarget,
    ) -> Result<(), Denied> {
        (actor.reaches(target) && actor.roles.iter().any(|role| role.grants(action)))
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
    ) -> Result<(), Denied> {
        Self::decide(actor, action, target)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use kc_model::{ClientId, RealmId, TenantContext, TenantId, UserId};

    use super::*;
    use crate::auth::{AdminArea, AdminRole, Reach};

    fn actor(reach: Reach, roles: impl IntoIterator<Item = AdminRole>) -> AdminActor {
        AdminActor {
            realm: TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            reach,
            user_id: UserId::generate(),
            client_id: ClientId::generate(),
            roles: roles.into_iter().collect(),
            ip_address: None,
        }
    }

    const VIEW_USERS: AdminAction = AdminAction::View(AdminArea::Users);

    #[test]
    fn realm_admins_reach_their_realm_only() {
        let admin = actor(Reach::Realm, [AdminRole::RealmAdmin]);
        let own = AdminTarget { realm: admin.realm };
        let sibling = AdminTarget {
            realm: admin.realm.tenant().realm(RealmId::generate()),
        };
        assert!(RoleAuthorizer::decide(&admin, VIEW_USERS, &own).is_ok());
        assert_eq!(
            RoleAuthorizer::decide(&admin, VIEW_USERS, &sibling),
            Err(Denied::new(VIEW_USERS))
        );
    }

    #[test]
    fn tenant_admins_reach_every_realm_of_their_tenant() {
        let admin = actor(Reach::Tenant, [AdminRole::Manage(AdminArea::Users)]);
        let sibling = AdminTarget {
            realm: admin.realm.tenant().realm(RealmId::generate()),
        };
        let foreign = AdminTarget {
            realm: TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
        };
        assert!(RoleAuthorizer::decide(&admin, VIEW_USERS, &sibling).is_ok());
        assert!(RoleAuthorizer::decide(&admin, VIEW_USERS, &foreign).is_err());
        let operator = AdminActor {
            reach: Reach::AllTenants,
            ..admin
        };
        assert!(RoleAuthorizer::decide(&operator, VIEW_USERS, &foreign).is_ok());
    }

    #[test]
    fn roles_must_cover_the_action() {
        let viewer = actor(Reach::Realm, [AdminRole::View(AdminArea::Clients)]);
        let target = AdminTarget {
            realm: viewer.realm,
        };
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
            RoleAuthorizer::decide(
                &nobody,
                VIEW_USERS,
                &AdminTarget {
                    realm: nobody.realm
                }
            )
            .is_err()
        );
    }
}
