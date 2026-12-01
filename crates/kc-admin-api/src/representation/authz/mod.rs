mod evaluation;
mod permissions;
mod refusals;

use kc_core::Reference;
use kc_model::authz::{Logic, Policy, PolicyOwner, PolicyRule};
use kc_model::validation::{Refusals, Validated, validated};
use kc_model::{FieldPath, PolicyId, PolicyName};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::vocabulary::authz::{
    AGGREGATE, CLIENT_SCOPES, CLIENTS, GROUPS, ORGANIZATIONS, POLICIES, ROLES, RULE, USERS,
};

pub(crate) use self::evaluation::access_request;
pub use self::evaluation::{
    AdminEvaluationRepresentation, AdminEvaluationRequest, EvaluatedAccess,
    EvaluatedPermissionRepresentation, EvaluatedPolicyRepresentation,
};
pub use self::permissions::AdminPermissionRepresentation;
pub use self::refusals::{aggregate_members, compile_refusal};
use self::refusals::{owner_refusal, rule_refusals};

/// An authorization policy of the realm: who it permits, by one rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<PolicyId>,
    pub name: PolicyName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub logic: Logic,
    pub rule: PolicyRule,
}

impl From<&Policy> for PolicyRepresentation {
    fn from(policy: &Policy) -> Self {
        Self {
            id: Some(policy.id),
            name: policy.name.clone(),
            description: policy.description.clone(),
            logic: policy.logic,
            rule: policy.rule.clone(),
        }
    }
}

impl PolicyRepresentation {
    /// `base` with this representation applied: the rule names someone, the bounds of a time
    /// window are in order and in range, and a policy of the realm has no rule about the
    /// request's token. Whether what it names exists is left to the caller
    /// ([`Self::references`]).
    pub fn apply(self, base: &Policy) -> Validated<Policy> {
        let refusals: Refusals = rule_refusals(&self.rule)
            .into_iter()
            .chain(owner_refusal(base.owner, &self.rule))
            .collect();
        validated(
            Policy {
                name: self.name,
                description: self.description,
                logic: self.logic,
                rule: self.rule,
                ..base.clone()
            },
            refusals,
        )
    }

    /// The entities the rule names, at their members; an aggregate names policies of `owner`.
    pub fn references(&self, owner: PolicyOwner) -> Vec<(FieldPath, Reference)> {
        let at = |kind: &str| FieldPath::member(RULE).at(kind);
        let named =
            |kind: &str, references: Vec<(String, Reference)>| -> Vec<(FieldPath, Reference)> {
                references
                    .into_iter()
                    .map(|(id, reference)| (at(kind).at(id), reference))
                    .collect()
            };
        match &self.rule {
            PolicyRule::Users(users) => named(
                USERS,
                users
                    .iter()
                    .map(|id| (id.to_string(), Reference::User(*id)))
                    .collect(),
            ),
            PolicyRule::Clients(clients) => named(
                CLIENTS,
                clients
                    .iter()
                    .map(|id| (id.to_string(), Reference::Client(*id)))
                    .collect(),
            ),
            PolicyRule::Roles(roles) => named(
                ROLES,
                roles
                    .keys()
                    .map(|id| (id.to_string(), Reference::Role(*id)))
                    .collect(),
            ),
            PolicyRule::Groups(groups) => named(
                GROUPS,
                groups
                    .keys()
                    .map(|id| (id.to_string(), Reference::Group(*id)))
                    .collect(),
            ),
            PolicyRule::Aggregate { policies, .. } => policies
                .iter()
                .map(|id| {
                    (
                        at(AGGREGATE).at(POLICIES).at(id.to_string()),
                        Reference::Policy(owner, *id),
                    )
                })
                .collect(),
            PolicyRule::ClientScopes(scopes) => named(
                CLIENT_SCOPES,
                scopes
                    .keys()
                    .map(|id| (id.to_string(), Reference::ClientScope(*id)))
                    .collect(),
            ),
            PolicyRule::Organizations(organizations) => named(
                ORGANIZATIONS,
                organizations
                    .iter()
                    .map(|id| (id.to_string(), Reference::Organization(*id)))
                    .collect(),
            ),
            PolicyRule::Time(_) | PolicyRule::Claim(_) => Vec::new(),
        }
    }
}
