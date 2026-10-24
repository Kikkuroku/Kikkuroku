use std::sync::Arc;

use kc_model::authz::DecisionStrategy;

use super::Policy;
use crate::decision::{Decision, decide_by};
use crate::identity::Identity;

/// Combines other policies by a decision strategy.
#[derive(Debug)]
pub(super) struct AggregateRule {
    members: Vec<Arc<dyn Policy>>,
    strategy: DecisionStrategy,
}

impl AggregateRule {
    pub(super) const fn new(members: Vec<Arc<dyn Policy>>, strategy: DecisionStrategy) -> Self {
        Self { members, strategy }
    }
}

impl Policy for AggregateRule {
    fn decide(&self, identity: &Identity) -> Decision {
        decide_by(
            self.strategy,
            self.members.iter().map(|member| member.decide(identity)),
        )
    }
}
