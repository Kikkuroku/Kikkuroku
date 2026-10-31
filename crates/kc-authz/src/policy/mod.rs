mod aggregate;
mod claim;
mod client;
mod client_scope;
mod group;
mod organization;
mod role;
mod time;
mod user;

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::sync::Arc;

use kc_model::PolicyId;
use kc_model::authz::{DecisionStrategy, Logic, PolicyRule};

use self::aggregate::AggregateRule;
use self::claim::ClaimRule;
use self::client::ClientRule;
use self::client_scope::ClientScopeRule;
use self::group::GroupRule;
use self::organization::OrganizationRule;
use self::role::RoleRule;
use self::time::TimeRule;
use self::user::UserRule;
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
    /// Fails when an aggregate names a policy missing from `definitions`, or contains itself.
    pub fn compile(definitions: &[kc_model::authz::Policy]) -> Result<Self, CompileError> {
        let by_id: BTreeMap<PolicyId, &kc_model::authz::Policy> = definitions
            .iter()
            .map(|definition| (definition.id, definition))
            .collect();
        let compiled = by_id.keys().try_fold(BTreeMap::new(), |compiled, id| {
            compile(*id, &by_id, compiled, &[])
        })?;
        Ok(Self { compiled })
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

/// `compiled` with the policy `id` and every policy it combines; `path` holds the aggregates
/// being compiled around it.
fn compile(
    id: PolicyId,
    definitions: &BTreeMap<PolicyId, &kc_model::authz::Policy>,
    compiled: BTreeMap<PolicyId, Arc<dyn Policy>>,
    path: &[PolicyId],
) -> Result<BTreeMap<PolicyId, Arc<dyn Policy>>, CompileError> {
    if compiled.contains_key(&id) {
        return Ok(compiled);
    }
    if path.contains(&id) {
        return Err(CompileError::new(CompileErrorKind::Cycle, id));
    }
    let definition = definitions
        .get(&id)
        .ok_or_else(|| CompileError::new(CompileErrorKind::Unknown, id))?;
    let (rule, compiled): (Arc<dyn Policy>, _) = match &definition.rule {
        PolicyRule::Aggregate { policies, strategy } => {
            let inner: Vec<PolicyId> = path.iter().copied().chain([id]).collect();
            let compiled = policies.iter().try_fold(compiled, |compiled, member| {
                compile(*member, definitions, compiled, &inner)
            })?;
            let members = policies
                .iter()
                .filter_map(|member| compiled.get(member).cloned())
                .collect();
            (Arc::new(AggregateRule::new(members, *strategy)), compiled)
        }
        PolicyRule::Users(users) => (Arc::new(UserRule::new(users.clone())), compiled),
        PolicyRule::Clients(clients) => (Arc::new(ClientRule::new(clients.clone())), compiled),
        PolicyRule::Roles(roles) => (Arc::new(RoleRule::new(roles.clone())), compiled),
        PolicyRule::Groups(groups) => (Arc::new(GroupRule::new(groups.clone())), compiled),
        PolicyRule::Time(window) => (Arc::new(TimeRule::new(*window)), compiled),
        PolicyRule::ClientScopes(scopes) => {
            (Arc::new(ClientScopeRule::new(scopes.clone())), compiled)
        }
        PolicyRule::Organizations(organizations) => (
            Arc::new(OrganizationRule::new(organizations.clone())),
            compiled,
        ),
        PolicyRule::Claim(claim) => (Arc::new(ClaimRule::new(claim.clone())), compiled),
    };
    let stated: Arc<dyn Policy> = Arc::new(Stated {
        rule,
        logic: definition.logic,
    });
    Ok(compiled.into_iter().chain([(id, stated)]).collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompileErrorKind {
    /// An aggregate names a policy that does not exist.
    Unknown,
    /// An aggregate contains itself, directly or through other aggregates.
    Cycle,
}

/// Why policies do not compile, and the policy concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompileError {
    kind: CompileErrorKind,
    policy: PolicyId,
}

impl CompileError {
    const fn new(kind: CompileErrorKind, policy: PolicyId) -> Self {
        Self { kind, policy }
    }

    pub const fn kind(&self) -> CompileErrorKind {
        self.kind
    }

    /// The missing policy, or the aggregate closing the cycle.
    pub const fn policy(&self) -> PolicyId {
        self.policy
    }
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.policy)
    }
}

impl Error for CompileError {}

#[cfg(test)]
mod tests;
