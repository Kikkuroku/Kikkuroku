use std::collections::BTreeSet;

use kc_model::OrganizationId;

use super::Policy;
use crate::decision::Decision;
use crate::identity::Identity;

/// Permits members of one of the listed organizations.
#[derive(Debug)]
pub(super) struct OrganizationRule(BTreeSet<OrganizationId>);

impl OrganizationRule {
    pub(super) const fn new(organizations: BTreeSet<OrganizationId>) -> Self {
        Self(organizations)
    }
}

impl Policy for OrganizationRule {
    fn decide(&self, identity: &Identity) -> Decision {
        Decision::of(
            self.0
                .iter()
                .any(|organization| identity.member_of(*organization)),
        )
    }
}
