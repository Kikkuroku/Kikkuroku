use kc_model::OrganizationAdmin;
use kc_model::vocabulary::management::role;

use super::{AdminAction, AdminArea};

/// A role of a realm's `realm-management` client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AdminRole {
    /// Every action in every area.
    RealmAdmin,
    /// Searching users; listings show the users fine-grained permissions let the actor view.
    QueryUsers,
    /// Listing groups; listings show the groups fine-grained permissions let the actor view.
    QueryGroups,
    View(AdminArea),
    /// Includes viewing the area.
    Manage(AdminArea),
    /// Signing in as other users.
    Impersonation,
}

impl AdminRole {
    pub const ALL: [Self; 20] = [
        Self::RealmAdmin,
        Self::QueryUsers,
        Self::QueryGroups,
        Self::View(AdminArea::Realm),
        Self::Manage(AdminArea::Realm),
        Self::View(AdminArea::Clients),
        Self::Manage(AdminArea::Clients),
        Self::View(AdminArea::Users),
        Self::Manage(AdminArea::Users),
        Self::View(AdminArea::Events),
        Self::Manage(AdminArea::Events),
        Self::View(AdminArea::Organizations),
        Self::Manage(AdminArea::Organizations),
        Self::View(AdminArea::IdentityProviders),
        Self::Manage(AdminArea::IdentityProviders),
        Self::View(AdminArea::Realms),
        Self::Manage(AdminArea::Realms),
        Self::View(AdminArea::Tenants),
        Self::Manage(AdminArea::Tenants),
        Self::Impersonation,
    ];

    /// The role's name in the `realm-management` client.
    pub const fn name(self) -> &'static str {
        match self {
            Self::RealmAdmin => role::REALM_ADMIN,
            Self::QueryUsers => role::QUERY_USERS,
            Self::QueryGroups => role::QUERY_GROUPS,
            Self::View(AdminArea::Realm) => role::VIEW_REALM,
            Self::Manage(AdminArea::Realm) => role::MANAGE_REALM,
            Self::View(AdminArea::Clients) => role::VIEW_CLIENTS,
            Self::Manage(AdminArea::Clients) => role::MANAGE_CLIENTS,
            Self::View(AdminArea::Users) => role::VIEW_USERS,
            Self::Manage(AdminArea::Users) => role::MANAGE_USERS,
            Self::View(AdminArea::Events) => role::VIEW_EVENTS,
            Self::Manage(AdminArea::Events) => role::MANAGE_EVENTS,
            Self::View(AdminArea::Organizations) => role::VIEW_ORGANIZATIONS,
            Self::Manage(AdminArea::Organizations) => role::MANAGE_ORGANIZATIONS,
            Self::View(AdminArea::IdentityProviders) => role::VIEW_IDENTITY_PROVIDERS,
            Self::Manage(AdminArea::IdentityProviders) => role::MANAGE_IDENTITY_PROVIDERS,
            Self::View(AdminArea::Realms) => role::VIEW_REALMS,
            Self::Manage(AdminArea::Realms) => role::MANAGE_REALMS,
            Self::View(AdminArea::Tenants) => role::VIEW_TENANTS,
            Self::Manage(AdminArea::Tenants) => role::MANAGE_TENANTS,
            Self::Impersonation => role::IMPERSONATION,
        }
    }

    /// The narrowest role granting `action`.
    pub const fn least_granting(action: AdminAction) -> Self {
        match action {
            AdminAction::Administer => Self::RealmAdmin,
            AdminAction::Query(AdminArea::Users) => Self::QueryUsers,
            AdminAction::QueryGroups => Self::QueryGroups,
            AdminAction::Query(area) | AdminAction::View(area) => Self::View(area),
            AdminAction::Manage(area) => Self::Manage(area),
            AdminAction::MapRoles | AdminAction::ManageMembership => Self::Manage(AdminArea::Users),
            AdminAction::Impersonate => Self::Impersonation,
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.name() == name)
    }

    pub fn grants(self, action: AdminAction) -> bool {
        match (self, action) {
            (Self::RealmAdmin, _)
            | (Self::QueryUsers, AdminAction::Query(AdminArea::Users))
            | (Self::QueryGroups, AdminAction::QueryGroups)
            | (Self::Impersonation, AdminAction::Impersonate) => true,
            (Self::View(held), AdminAction::Query(wanted) | AdminAction::View(wanted))
            | (
                Self::Manage(held),
                AdminAction::Query(wanted)
                | AdminAction::View(wanted)
                | AdminAction::Manage(wanted),
            ) => held == wanted,
            (Self::View(held) | Self::Manage(held), AdminAction::QueryGroups)
            | (Self::Manage(held), AdminAction::MapRoles | AdminAction::ManageMembership) => {
                held == AdminArea::Users
            }
            (Self::QueryUsers | Self::QueryGroups | Self::Impersonation, _)
            | (
                Self::View(_),
                AdminAction::Manage(_) | AdminAction::MapRoles | AdminAction::ManageMembership,
            )
            | (
                Self::View(_) | Self::Manage(_),
                AdminAction::Administer | AdminAction::Impersonate,
            ) => false,
        }
    }
}

/// Whether an organization admin may perform `action` in its organization.
pub(super) const fn delegated(admin: OrganizationAdmin, action: AdminAction) -> bool {
    matches!(
        (admin, action),
        (
            OrganizationAdmin::View | OrganizationAdmin::Manage,
            AdminAction::View(AdminArea::Organizations)
        ) | (
            OrganizationAdmin::Manage,
            AdminAction::Manage(AdminArea::Organizations)
        )
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for role in AdminRole::ALL {
            assert_eq!(AdminRole::parse(role.name()), Some(role));
        }
        assert_eq!(AdminRole::parse("offline_access"), None);
    }

    #[test]
    fn manage_implies_view_of_the_same_area_only() {
        let manage_users = AdminRole::Manage(AdminArea::Users);
        assert!(manage_users.grants(AdminAction::View(AdminArea::Users)));
        assert!(manage_users.grants(AdminAction::Manage(AdminArea::Users)));
        assert!(!manage_users.grants(AdminAction::View(AdminArea::Clients)));
        let view_realm = AdminRole::View(AdminArea::Realm);
        assert!(view_realm.grants(AdminAction::View(AdminArea::Realm)));
        assert!(!view_realm.grants(AdminAction::Manage(AdminArea::Realm)));
        assert!(AdminRole::RealmAdmin.grants(AdminAction::Manage(AdminArea::Clients)));
    }

    #[test]
    fn impersonating_is_no_part_of_managing_users() {
        let action = AdminAction::Impersonate;
        assert!(AdminRole::Impersonation.grants(action));
        assert!(AdminRole::RealmAdmin.grants(action));
        assert!(!AdminRole::Manage(AdminArea::Users).grants(action));
        assert!(!AdminRole::Impersonation.grants(AdminAction::View(AdminArea::Users)));
        assert_eq!(AdminRole::least_granting(action), AdminRole::Impersonation);
    }

    #[test]
    fn mapping_roles_and_memberships_are_part_of_managing_users() {
        for action in [AdminAction::MapRoles, AdminAction::ManageMembership] {
            assert!(AdminRole::Manage(AdminArea::Users).grants(action));
            assert!(AdminRole::RealmAdmin.grants(action));
            assert!(!AdminRole::View(AdminArea::Users).grants(action));
            assert!(!AdminRole::Manage(AdminArea::Clients).grants(action));
            assert_eq!(
                AdminRole::least_granting(action),
                AdminRole::Manage(AdminArea::Users)
            );
        }
    }

    #[test]
    fn querying_users_is_part_of_viewing_them() {
        let query_users = AdminAction::Query(AdminArea::Users);
        assert!(AdminRole::QueryUsers.grants(query_users));
        assert!(!AdminRole::QueryUsers.grants(AdminAction::View(AdminArea::Users)));
        assert!(AdminRole::View(AdminArea::Users).grants(query_users));
        assert!(AdminRole::Manage(AdminArea::Users).grants(query_users));
        assert!(!AdminRole::View(AdminArea::Clients).grants(query_users));
        assert_eq!(
            AdminRole::least_granting(query_users),
            AdminRole::QueryUsers
        );
    }

    #[test]
    fn listing_groups_is_part_of_viewing_users() {
        let action = AdminAction::QueryGroups;
        assert!(AdminRole::QueryGroups.grants(action));
        assert!(AdminRole::View(AdminArea::Users).grants(action));
        assert!(AdminRole::Manage(AdminArea::Users).grants(action));
        assert!(!AdminRole::QueryUsers.grants(action));
        assert!(!AdminRole::View(AdminArea::Clients).grants(action));
        assert!(!AdminRole::QueryGroups.grants(AdminAction::View(AdminArea::Users)));
        assert!(!AdminRole::QueryGroups.grants(AdminAction::Query(AdminArea::Users)));
        assert_eq!(AdminRole::least_granting(action), AdminRole::QueryGroups);
    }
}
