use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use kc_model::PolicyId;
use kc_model::authz::{AGGREGATE_DEPTH_LIMIT, AGGREGATE_SIZE_LIMIT, DecisionStrategy, PolicyRule};

use super::aggregate::AggregateRule;
use super::claim::ClaimRule;
use super::client::ClientRule;
use super::client_scope::ClientScopeRule;
use super::error::{CompileError, CompileErrorKind};
use super::group::GroupRule;
use super::organization::OrganizationRule;
use super::role::RoleRule;
use super::time::TimeRule;
use super::user::UserRule;
use super::{Policy, Stated};

pub(super) type Definitions<'a> = BTreeMap<PolicyId, &'a kc_model::authz::Policy>;
pub(super) type CompiledPolicies = BTreeMap<PolicyId, Compiled>;

/// A compiled policy with what deciding it costs.
#[derive(Debug, Clone)]
pub(super) struct Compiled {
    pub(super) policy: Arc<dyn Policy>,
    cost: Cost,
}

#[derive(Debug, Clone, Copy)]
struct Cost {
    /// The aggregates nested under the policy, itself included.
    depth: usize,
    /// The policies one decision decides, each counted as often as it is reached.
    size: usize,
}

const LEAF: Cost = Cost { depth: 0, size: 1 };

/// `compiled` with the policy `id` and every policy it combines; `path` holds the aggregates
/// being compiled around it.
pub(super) fn compile(
    id: PolicyId,
    definitions: &Definitions<'_>,
    compiled: CompiledPolicies,
    path: &[PolicyId],
) -> Result<CompiledPolicies, CompileError> {
    if compiled.contains_key(&id) {
        return Ok(compiled);
    }
    if path.contains(&id) {
        return Err(CompileError::new(CompileErrorKind::Cycle, id));
    }
    let definition = definitions
        .get(&id)
        .ok_or_else(|| CompileError::new(CompileErrorKind::Unknown, id))?;
    let (compiled, rule, cost): (_, Arc<dyn Policy>, _) = match &definition.rule {
        PolicyRule::Aggregate { policies, strategy } => {
            let aggregated = Aggregated { id, definitions };
            aggregated.compile(policies, *strategy, compiled, path)?
        }
        PolicyRule::Users(users) => (compiled, Arc::new(UserRule::new(users.clone())), LEAF),
        PolicyRule::Clients(clients) => {
            (compiled, Arc::new(ClientRule::new(clients.clone())), LEAF)
        }
        PolicyRule::Roles(roles) => (compiled, Arc::new(RoleRule::new(roles.clone())), LEAF),
        PolicyRule::Groups(groups) => (compiled, Arc::new(GroupRule::new(groups.clone())), LEAF),
        PolicyRule::Time(window) => (compiled, Arc::new(TimeRule::new(*window)), LEAF),
        PolicyRule::ClientScopes(scopes) => (
            compiled,
            Arc::new(ClientScopeRule::new(scopes.clone())),
            LEAF,
        ),
        PolicyRule::Organizations(organizations) => (
            compiled,
            Arc::new(OrganizationRule::new(organizations.clone())),
            LEAF,
        ),
        PolicyRule::Claim(claim) => (compiled, Arc::new(ClaimRule::new(claim.clone())), LEAF),
    };
    let policy: Arc<dyn Policy> = Arc::new(Stated {
        rule,
        logic: definition.logic,
    });
    Ok(with(compiled, id, Compiled { policy, cost }))
}

/// The aggregate `id` among `definitions`.
struct Aggregated<'a> {
    id: PolicyId,
    definitions: &'a Definitions<'a>,
}

impl Aggregated<'_> {
    fn refused(&self, kind: CompileErrorKind) -> CompileError {
        CompileError::new(kind, self.id)
    }

    fn compile(
        &self,
        members: &BTreeSet<PolicyId>,
        strategy: DecisionStrategy,
        compiled: CompiledPolicies,
        path: &[PolicyId],
    ) -> Result<(CompiledPolicies, Arc<dyn Policy>, Cost), CompileError> {
        if path.len() >= AGGREGATE_DEPTH_LIMIT {
            return Err(self.refused(CompileErrorKind::TooDeep));
        }
        let inner: Vec<PolicyId> = path.iter().copied().chain([self.id]).collect();
        let compiled = members.iter().try_fold(compiled, |compiled, member| {
            compile(*member, self.definitions, compiled, &inner)
        })?;
        let combined: Vec<&Compiled> = members
            .iter()
            .filter_map(|member| compiled.get(member))
            .collect();
        let cost = self.cost(combined.iter().map(|member| member.cost))?;
        let rule = AggregateRule::new(
            combined
                .iter()
                .map(|member| Arc::clone(&member.policy))
                .collect(),
            strategy,
        );
        Ok((compiled, Arc::new(rule), cost))
    }

    /// What deciding the aggregate costs; fails over a limit.
    fn cost(&self, members: impl Iterator<Item = Cost>) -> Result<Cost, CompileError> {
        let cost = members.fold(LEAF, |cost, member| Cost {
            depth: cost.depth.max(member.depth.saturating_add(1)),
            size: cost.size.saturating_add(member.size),
        });
        let cost = Cost {
            depth: cost.depth.max(1),
            ..cost
        };
        if cost.depth > AGGREGATE_DEPTH_LIMIT {
            Err(self.refused(CompileErrorKind::TooDeep))
        } else if cost.size > AGGREGATE_SIZE_LIMIT {
            Err(self.refused(CompileErrorKind::TooLarge))
        } else {
            Ok(cost)
        }
    }
}

fn with(compiled: CompiledPolicies, id: PolicyId, policy: Compiled) -> CompiledPolicies {
    let mut compiled = compiled;
    compiled.insert(id, policy);
    compiled
}
