mod aggregate;
mod claim;
mod client;
mod client_scope;
mod compile;
mod error;
mod group;
mod organization;
mod role;
mod time;
mod user;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use kc_model::PolicyId;
use kc_model::authz::{DecisionStrategy, Logic};

use self::compile::{CompiledPolicies, Definitions, compile};
pub use self::error::{CompileError, CompileErrorKind};
use crate::decision::{Decision, decide_by};
use crate::identity::Identity;

/// Decides about who asks; one implementation per kind of rule.
pub trait Policy: fmt::Debug + Send + Sync {
    fn decide(&self, identity: &Identity) -> Decision;
}

/// A rule under the logic of its policy.
#[derive(Debug)]
struct Stated {
    rule: Arc<dyn Policy>,
    logic: Logic,
}

impl Policy for Stated {
    fn decide(&self, identity: &Identity) -> Decision {
        self.rule.decide(identity).under(self.logic)
    }
}

/// The policies of a realm, compiled: an aggregate holds the policies it combines, so deciding
/// reads nothing else.
#[derive(Debug, Clone, Default)]
pub struct Policies {
    compiled: BTreeMap<PolicyId, Arc<dyn Policy>>,
}

impl Policies {
    /// Fails when an aggregate names a policy missing from `definitions`, contains itself,
    /// nests deeper than [`AGGREGATE_DEPTH_LIMIT`](kc_model::authz::AGGREGATE_DEPTH_LIMIT) or
    /// decides more policies than
    /// [`AGGREGATE_SIZE_LIMIT`](kc_model::authz::AGGREGATE_SIZE_LIMIT).
    pub fn compile(definitions: &[kc_model::authz::Policy]) -> Result<Self, CompileError> {
        let by_id: Definitions<'_> = definitions
            .iter()
            .map(|definition| (definition.id, definition))
            .collect();
        let compiled = by_id
            .keys()
            .try_fold(CompiledPolicies::new(), |compiled, id| {
                compile(*id, &by_id, compiled, &[])
            })?;
        Ok(Self {
            compiled: compiled
                .into_iter()
                .map(|(id, compiled)| (id, compiled.policy))
                .collect(),
        })
    }

    pub fn get(&self, id: PolicyId) -> Option<&dyn Policy> {
        self.compiled.get(&id).map(AsRef::as_ref)
    }

    /// What `strategy` makes of the decisions of the policies `ids` about `identity`; an id
    /// naming no policy denies.
    pub fn decide<'a>(
        &self,
        ids: impl IntoIterator<Item = &'a PolicyId>,
        strategy: DecisionStrategy,
        identity: &Identity,
    ) -> Decision {
        decide_by(
            strategy,
            ids.into_iter().map(|id| {
                self.get(*id)
                    .map_or(Decision::Deny, |policy| policy.decide(identity))
            }),
        )
    }
}

#[cfg(test)]
mod tests;
