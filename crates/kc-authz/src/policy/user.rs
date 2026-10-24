use std::collections::BTreeSet;

use kc_model::UserId;

use super::Policy;
use crate::decision::Decision;
use crate::identity::Identity;

/// Permits the listed users.
#[derive(Debug)]
pub(super) struct UserRule(BTreeSet<UserId>);

impl UserRule {
    pub(super) const fn new(users: BTreeSet<UserId>) -> Self {
        Self(users)
    }
}

impl Policy for UserRule {
    fn decide(&self, identity: &Identity) -> Decision {
        Decision::of(identity.user().is_some_and(|user| self.0.contains(&user)))
    }
}
