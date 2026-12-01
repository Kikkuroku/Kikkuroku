use kc_model::User;

/// Whether `user` has no required action pending. Grants that start a session without the
/// browser login cannot run the actions, so they refuse users who are not set up.
pub(crate) fn set_up(user: &User) -> bool {
    user.required_actions.is_empty()
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_model::vocabulary::required_action;
    use kc_model::{RealmId, TenantContext, TenantId, UserId};

    use super::*;

    #[test]
    fn users_with_a_pending_action_are_not_set_up() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let user = User::new(
            UserId::generate(),
            realm,
            "jane".parse().unwrap(),
            Utc::now(),
        );
        assert!(set_up(&user));
        let pending = User {
            required_actions: [required_action::UPDATE_PASSWORD.parse().unwrap()].into(),
            ..user
        };
        assert!(!set_up(&pending));
    }
}
