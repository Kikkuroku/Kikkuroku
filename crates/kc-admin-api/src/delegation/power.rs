use kc_model::authz::{ClientAccess, Grant, GroupAccess, OrganizationAccess, UserAccess};
use kc_model::{OrganizationAdmin, RealmContext, UserId};
use kc_storage::TenantTransaction;

use crate::auth::{AdminAction, AdminActor, AdminArea, AdminTarget, RoleAuthorizer};
use crate::error::AdminError;

/// The admin role's action a permission's grant amounts to.
pub(super) fn amounts_to(grant: &Grant) -> AdminAction {
    let (area, views) = match grant {
        Grant::Users { access, .. } => (
            AdminArea::Users,
            access.iter().all(|access| *access == UserAccess::View),
        ),
        Grant::Groups { access, .. } => (
            AdminArea::Users,
            access
                .iter()
                .all(|access| matches!(access, GroupAccess::View | GroupAccess::ViewMembers)),
        ),
        Grant::Roles { .. } => (AdminArea::Users, false),
        Grant::Clients { access, .. } => (
            AdminArea::Clients,
            access.iter().all(|access| *access == ClientAccess::View),
        ),
        Grant::Organizations { access, .. } => (
            AdminArea::Organizations,
            access
                .iter()
                .all(|access| *access == OrganizationAccess::View),
        ),
    };
    if views {
        AdminAction::View(area)
    } else {
        AdminAction::Manage(area)
    }
}

pub(super) fn holds(actor: &AdminActor, action: AdminAction, target: &AdminTarget) -> bool {
    RoleAuthorizer::decide(actor, action, target).is_ok()
}

/// Whether `actor` may do in every organization `user` administers what `user` may.
pub(crate) async fn covers_organizations(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    actor: &AdminActor,
    user: UserId,
) -> Result<bool, AdminError> {
    Ok(tx
        .organizations()
        .memberships_of(realm, user)
        .await?
        .into_iter()
        .filter_map(|member| member.admin.map(|admin| (member.organization_id, admin)))
        .all(|(organization, admin)| {
            let action = match admin {
                OrganizationAdmin::View => AdminAction::View(AdminArea::Organizations),
                OrganizationAdmin::Manage => AdminAction::Manage(AdminArea::Organizations),
            };
            let target = AdminTarget::Organization {
                realm,
                organization,
            };
            holds(actor, action, &target)
        }))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use kc_model::authz::Targets;

    use super::*;

    #[test]
    fn grants_amount_to_the_narrowest_role_covering_them() {
        let clients = |access: &[ClientAccess]| Grant::Clients {
            targets: Targets::All,
            access: access.iter().copied().collect(),
        };
        assert_eq!(
            amounts_to(&clients(&[ClientAccess::View])),
            AdminAction::View(AdminArea::Clients)
        );
        assert_eq!(
            amounts_to(&clients(&[ClientAccess::View, ClientAccess::Manage])),
            AdminAction::Manage(AdminArea::Clients)
        );
        let members = Grant::Groups {
            targets: kc_model::authz::GroupTargets::All,
            access: BTreeSet::from([GroupAccess::ViewMembers, GroupAccess::ManageMembers]),
        };
        assert_eq!(amounts_to(&members), AdminAction::Manage(AdminArea::Users));
    }
}
