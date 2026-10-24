use std::collections::BTreeMap;

use kc_model::GroupId;
use kc_model::authz::GroupReach;

use super::Policy;
use crate::decision::Decision;
use crate::identity::Identity;

/// Permits members of one of the listed groups, or of a group below one reaching its subtree.
#[derive(Debug)]
pub(super) struct GroupRule(BTreeMap<GroupId, GroupReach>);

impl GroupRule {
    pub(super) const fn new(groups: BTreeMap<GroupId, GroupReach>) -> Self {
        Self(groups)
    }
}

impl Policy for GroupRule {
    fn decide(&self, identity: &Identity) -> Decision {
        Decision::of(
            self.0
                .iter()
                .any(|(group, reach)| identity.belongs_to(*group, *reach)),
        )
    }
}
