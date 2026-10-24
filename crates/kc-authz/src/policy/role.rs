use std::collections::BTreeMap;

use kc_model::RoleId;
use kc_model::authz::RoleRequirement;

use super::Policy;
use crate::decision::Decision;
use crate::identity::Identity;

/// Permits whoever holds every required role and at least one of the roles.
#[derive(Debug)]
pub(super) struct RoleRule(BTreeMap<RoleId, RoleRequirement>);

impl RoleRule {
    pub(super) const fn new(roles: BTreeMap<RoleId, RoleRequirement>) -> Self {
        Self(roles)
    }
}

impl Policy for RoleRule {
    fn decide(&self, identity: &Identity) -> Decision {
        let required = self
            .0
            .iter()
            .filter(|(_, requirement)| **requirement == RoleRequirement::Required)
            .all(|(role, _)| identity.holds(*role));
        let any = self.0.keys().any(|role| identity.holds(*role));
        Decision::of(required && any)
    }
}
