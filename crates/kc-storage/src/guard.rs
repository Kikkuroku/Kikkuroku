use kc_model::{Quota, UserId};

use crate::vocabulary::guard;

/// What concurrent transactions take turns on ([`TenantTransaction::guard`]): a count that
/// gates a creation.
///
/// [`TenantTransaction::guard`]: crate::TenantTransaction::guard
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GuardKey {
    Quota(Quota),
    /// A user's sessions, which session limits count.
    UserSessions(UserId),
}

impl GuardKey {
    /// The key as storage keeps it.
    #[must_use]
    pub fn name(self) -> String {
        match self {
            Self::Quota(quota) => [guard::QUOTA, quota_name(quota)].concat(),
            Self::UserSessions(user) => [guard::USER_SESSIONS, &user.to_string()].concat(),
        }
    }
}

const fn quota_name(quota: Quota) -> &'static str {
    match quota {
        Quota::Realms => guard::quota::REALMS,
        Quota::Clients => guard::quota::CLIENTS,
        Quota::Users => guard::quota::USERS,
        Quota::Extensions => guard::quota::EXTENSIONS,
        Quota::ExtensionModuleBytes => guard::quota::EXTENSION_MODULE_BYTES,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn every_key_has_a_name_of_its_own() {
        let user = UserId::generate();
        let keys = [
            GuardKey::Quota(Quota::Realms),
            GuardKey::Quota(Quota::Clients),
            GuardKey::Quota(Quota::Users),
            GuardKey::Quota(Quota::Extensions),
            GuardKey::Quota(Quota::ExtensionModuleBytes),
            GuardKey::UserSessions(user),
            GuardKey::UserSessions(UserId::generate()),
        ];
        let names: BTreeSet<String> = keys.into_iter().map(GuardKey::name).collect();
        assert_eq!(names.len(), keys.len());
        assert_eq!(
            GuardKey::UserSessions(user).name(),
            format!("sessions:{user}")
        );
    }
}
