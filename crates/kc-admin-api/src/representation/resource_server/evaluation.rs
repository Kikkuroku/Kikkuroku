use std::collections::{BTreeMap, BTreeSet};

use kc_authz::Decision;
use kc_authz::protection::{
    AccessDecision, Evaluation, PermissionDecision, Reason, Requested, ResourceDecision,
};
use kc_model::validation::Validated;
use kc_model::{
    ClientId, ClientScopeId, FieldPath, Invalid, PolicyId, Refused, ResourceId,
    ResourcePermissionId, ResourceScopeId, UserId,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::vocabulary::authz::PERMISSIONS;

/// Who asks for what, to see what the resource server's permissions decide.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvaluationRequest {
    pub user: UserId,
    /// The client the user's token would be issued to; the resource server when absent.
    #[serde(default)]
    pub client: Option<ClientId>,
    /// The client scopes the token would carry.
    #[serde(default)]
    pub scopes: BTreeSet<ClientScopeId>,
    /// The claims the token would carry.
    #[serde(default)]
    pub claims: Map<String, Value>,
    /// The access asked for; every resource when empty.
    #[serde(default)]
    pub permissions: Vec<RequestedRepresentation>,
}

/// Access asked for: a resource with every scope of it or only some, or some scopes of every
/// resource having one of them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestedRepresentation {
    #[serde(default)]
    pub resource: Option<ResourceId>,
    #[serde(default)]
    pub scopes: BTreeSet<ResourceScopeId>,
}

impl EvaluationRequest {
    /// What the request asks for; an entry naming neither a resource nor scopes is refused.
    pub fn requested(&self) -> Validated<Vec<Requested>> {
        let (requested, refusals): (Vec<_>, Vec<_>) = self
            .permissions
            .iter()
            .enumerate()
            .map(
                |(index, permission)| match (permission.resource, permission.scopes.is_empty()) {
                    (Some(resource), true) => Ok(Requested::Resource(resource)),
                    (Some(resource), false) => Ok(Requested::ResourceScopes(
                        resource,
                        permission.scopes.clone(),
                    )),
                    (None, false) => Ok(Requested::Scopes(permission.scopes.clone())),
                    (None, true) => Err(Refused::new(
                        FieldPath::member(PERMISSIONS).index(index),
                        Invalid::Required,
                    )),
                },
            )
            .partition(Result::is_ok);
        if refusals.is_empty() {
            Ok(requested.into_iter().flatten().collect())
        } else {
            Err(refusals.into_iter().filter_map(Result::err).collect())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DecisionRepresentation {
    Permit,
    Deny,
}

impl From<Decision> for DecisionRepresentation {
    fn from(decision: Decision) -> Self {
        match decision {
            Decision::Permit => Self::Permit,
            Decision::Deny => Self::Deny,
        }
    }
}

/// What a permission decided, and what each of its policies decided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PermissionDecisionRepresentation {
    pub permission: ResourcePermissionId,
    pub decision: DecisionRepresentation,
    pub policies: BTreeMap<PolicyId, DecisionRepresentation>,
}

/// Why access was decided as it was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReasonRepresentation {
    /// The resource server enforces no permissions.
    NotEnforced,
    /// No permission covers the access; the server's enforcement decided.
    Uncovered,
    /// The permissions covering the access, combined by the server's strategy.
    Permissions(Vec<PermissionDecisionRepresentation>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessRepresentation {
    pub decision: DecisionRepresentation,
    pub reason: ReasonRepresentation,
}

/// The decisions about one resource: the resource's own for a resource without scopes, each
/// scope's asked for otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResourceDecisionRepresentation {
    pub resource: ResourceId,
    pub granted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access: Option<AccessRepresentation>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub scopes: BTreeMap<ResourceScopeId, AccessRepresentation>,
}

/// What the resource server's permissions decide for who asks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvaluationRepresentation {
    pub resources: Vec<ResourceDecisionRepresentation>,
}

impl From<&PermissionDecision> for PermissionDecisionRepresentation {
    fn from(decided: &PermissionDecision) -> Self {
        Self {
            permission: decided.permission,
            decision: decided.decision.into(),
            policies: decided
                .policies
                .iter()
                .map(|(policy, decision)| (*policy, (*decision).into()))
                .collect(),
        }
    }
}

impl From<&AccessDecision> for AccessRepresentation {
    fn from(access: &AccessDecision) -> Self {
        Self {
            decision: access.decision.into(),
            reason: match &access.reason {
                Reason::NotEnforced => ReasonRepresentation::NotEnforced,
                Reason::Uncovered => ReasonRepresentation::Uncovered,
                Reason::Permissions(decided) => ReasonRepresentation::Permissions(
                    decided
                        .iter()
                        .map(PermissionDecisionRepresentation::from)
                        .collect(),
                ),
            },
        }
    }
}

impl From<&ResourceDecision> for ResourceDecisionRepresentation {
    fn from(decision: &ResourceDecision) -> Self {
        let (access, scopes) = match decision {
            ResourceDecision::Unscoped { access, .. } => (Some(access.into()), BTreeMap::new()),
            ResourceDecision::Scoped { scopes, .. } => (
                None,
                scopes
                    .iter()
                    .map(|(scope, access)| (*scope, access.into()))
                    .collect(),
            ),
        };
        Self {
            resource: decision.resource(),
            granted: decision.granted(),
            access,
            scopes,
        }
    }
}

impl From<&Evaluation> for EvaluationRepresentation {
    fn from(evaluation: &Evaluation) -> Self {
        Self {
            resources: evaluation
                .resources
                .iter()
                .map(ResourceDecisionRepresentation::from)
                .collect(),
        }
    }
}
