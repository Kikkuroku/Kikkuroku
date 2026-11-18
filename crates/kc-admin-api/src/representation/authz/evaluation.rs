use std::collections::BTreeMap;

use kc_authz::{AccessRequest, Explanation};
use kc_model::authz::{
    ClientAccess, Effect, GroupAccess, OrganizationAccess, RoleAccess, UserAccess,
};
use kc_model::{
    AdminPermissionId, ClientId, GroupId, OrganizationId, PermissionName, PolicyId, PolicyName,
    RoleId, UserId,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::representation::DecisionRepresentation;

/// What the realm's fine-grained admin permissions decide when an administrator of the realm
/// asks for access to one entity, and why.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdminEvaluationRequest {
    /// The administrator, a user of the realm.
    pub admin: UserId,
    /// The client the administrator's token is issued to, for client policies; none unless set.
    #[serde(default)]
    pub client: Option<ClientId>,
    pub access: EvaluatedAccess,
}

/// The entity and what the administrator would do with it.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EvaluatedAccess {
    User {
        user: UserId,
        access: UserAccess,
    },
    Group {
        group: GroupId,
        access: GroupAccess,
    },
    Client {
        client: ClientId,
        access: ClientAccess,
    },
    Role {
        role: RoleId,
        access: RoleAccess,
    },
    Organization {
        organization: OrganizationId,
        access: OrganizationAccess,
    },
}

/// The decision, every permission that speaks to the access, and the administrator's roles,
/// which allow actions by themselves whatever the permissions decide.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdminEvaluationRepresentation {
    /// Absent when no permission covering the access applies to the administrator: the
    /// permissions neither allow nor refuse it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<DecisionRepresentation>,
    /// Most specific first: level 0 is the entity itself, then its groups or ancestors nearest
    /// first, then every entity of its type. A denial among the deciding ones wins.
    pub permissions: Vec<EvaluatedPermissionRepresentation>,
    /// The administrator's `realm-management` roles; an operation's `x-required-roles` allow it
    /// without any permission.
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvaluatedPermissionRepresentation {
    pub id: AdminPermissionId,
    pub name: PermissionName,
    pub effect: Effect,
    pub level: usize,
    /// Whether its policies, combined by its strategy, select the administrator.
    pub applies: bool,
    /// Whether it is among the permissions that made the decision.
    pub decided: bool,
    pub policies: Vec<EvaluatedPolicyRepresentation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvaluatedPolicyRepresentation {
    pub id: PolicyId,
    /// Absent for a policy that no longer exists, which denies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<PolicyName>,
    pub decision: DecisionRepresentation,
}

impl AdminEvaluationRepresentation {
    pub(crate) fn of(
        explanation: &Explanation<'_>,
        policies: &BTreeMap<PolicyId, PolicyName>,
        roles: Vec<String>,
    ) -> Self {
        Self {
            decision: explanation.decision.map(DecisionRepresentation::from),
            permissions: explanation
                .covering
                .iter()
                .map(|covering| EvaluatedPermissionRepresentation {
                    id: covering.permission.id,
                    name: covering.permission.name.clone(),
                    effect: covering.permission.effect,
                    level: covering.level,
                    applies: covering.applies,
                    decided: covering.decided,
                    policies: covering
                        .policies
                        .iter()
                        .map(|(id, decision)| EvaluatedPolicyRepresentation {
                            id: *id,
                            name: policies.get(id).cloned(),
                            decision: DecisionRepresentation::from(*decision),
                        })
                        .collect(),
                })
                .collect(),
            roles,
        }
    }
}

/// What deciding `access` needs to know about its entity, which `lineage` and `ancestors`
/// answer for users and groups.
pub(crate) fn access_request(
    access: EvaluatedAccess,
    lineage: Vec<std::collections::BTreeSet<GroupId>>,
    ancestors: Vec<GroupId>,
) -> AccessRequest {
    match access {
        EvaluatedAccess::User { user, access } => AccessRequest::User {
            user,
            lineage,
            access,
        },
        EvaluatedAccess::Group { group, access } => AccessRequest::Group {
            group,
            ancestors,
            access,
        },
        EvaluatedAccess::Client { client, access } => AccessRequest::Client { client, access },
        EvaluatedAccess::Role { role, access } => AccessRequest::Role { role, access },
        EvaluatedAccess::Organization {
            organization,
            access,
        } => AccessRequest::Organization {
            organization,
            access,
        },
    }
}
