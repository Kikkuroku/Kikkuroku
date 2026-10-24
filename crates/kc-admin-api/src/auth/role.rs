use kc_model::OrganizationAdmin;
use kc_model::vocabulary::management::role;

use super::{AdminAction, AdminArea};

/// A role of a realm's `realm-management` client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AdminRole {
    /// Every action in every area.
    RealmAdmin,
    View(AdminArea),
    /// Includes viewing the area.
    Manage(AdminArea),
}

impl AdminRole {
    pub const ALL: [Self; 15] = [
        Self::RealmAdmin,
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
        Self::View(AdminArea::Realms),
        Self::Manage(AdminArea::Realms),
        Self::View(AdminArea::Tenants),
        Self::Manage(AdminArea::Tenants),
    ];

    /// The role's name in the `realm-management` client.
    pub const fn name(self) -> &'static str {
        match self {
            Self::RealmAdmin => role::REALM_ADMIN,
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
            Self::View(AdminArea::Realms) => role::VIEW_REALMS,
            Self::Manage(AdminArea::Realms) => role::MANAGE_REALMS,
            Self::View(AdminArea::Tenants) => role::VIEW_TENANTS,
            Self::Manage(AdminArea::Tenants) => role::MANAGE_TENANTS,
        }
    }

    /// The narrowest role granting `action`.
    pub const fn least_granting(action: AdminAction) -> Self {
        match action {
            AdminAction::View(area) => Self::View(area),
            AdminAction::Manage(area) => Self::Manage(area),
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.name() == name)
    }

    pub fn grants(self, action: AdminAction) -> bool {
        match (self, action) {
            (Self::RealmAdmin, _) => true,
            (Self::View(held), AdminAction::View(wanted)) => held == wanted,
            (Self::Manage(held), AdminAction::View(wanted) | AdminAction::Manage(wanted)) => {
                held == wanted
            }
            (Self::View(_), AdminAction::Manage(_)) => false,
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
}
