//! A client acting as resource server: its settings, scopes, resources and permissions. Its
//! policies are [`super::PolicyRepresentation`]s.

mod evaluation;

use std::collections::{BTreeMap, BTreeSet};

use kc_core::Reference;
use kc_model::authz::{DecisionStrategy, PolicyOwner};
use kc_model::resource_server::{
    Enforcement, Protects, Resource, ResourcePermission, ResourceRegistration, ResourceScope,
    ResourceSelection, ResourceServer,
};
use kc_model::validation::{Refusals, Validated, validated};
use kc_model::{
    FieldPath, Invalid, PermissionName, PolicyId, Refused, ResourceId, ResourceName,
    ResourcePermissionId, ResourceScopeId, ResourceScopeName, ResourceType, ResourceUri,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

pub use self::evaluation::{
    AccessRepresentation, DecisionRepresentation, EvaluationRepresentation, EvaluationRequest,
    PermissionDecisionRepresentation, ReasonRepresentation, RequestedRepresentation,
    ResourceDecisionRepresentation,
};
use crate::vocabulary::authz::{POLICIES, PROTECTS, RESOURCES, SCOPES};

/// How the client's permissions apply as resource server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceServerRepresentation {
    #[serde(default)]
    pub enforcement: Enforcement,
    /// How the decisions of the permissions covering the same access combine.
    #[serde(default)]
    pub strategy: DecisionStrategy,
    /// Whether the client manages its resources through the resource registration endpoint.
    #[serde(default)]
    pub registration: ResourceRegistration,
}

impl From<ResourceServer> for ResourceServerRepresentation {
    fn from(settings: ResourceServer) -> Self {
        Self {
            enforcement: settings.enforcement,
            strategy: settings.strategy,
            registration: settings.registration,
        }
    }
}

impl From<ResourceServerRepresentation> for ResourceServer {
    fn from(representation: ResourceServerRepresentation) -> Self {
        Self {
            enforcement: representation.enforcement,
            strategy: representation.strategy,
            registration: representation.registration,
        }
    }
}

/// A kind of access to the resource server's resources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceScopeRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ResourceScopeId>,
    pub name: ResourceScopeName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_uri: Option<Url>,
}

impl From<&ResourceScope> for ResourceScopeRepresentation {
    fn from(scope: &ResourceScope) -> Self {
        Self {
            id: Some(scope.id),
            name: scope.name.clone(),
            display_name: scope.display_name.clone(),
            icon_uri: scope.icon_uri.clone(),
        }
    }
}

impl ResourceScopeRepresentation {
    #[must_use]
    pub fn apply(self, base: &ResourceScope) -> ResourceScope {
        ResourceScope {
            name: self.name,
            display_name: self.display_name,
            icon_uri: self.icon_uri,
            ..base.clone()
        }
    }
}

/// Something the resource server protects; its scopes by id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ResourceId>,
    pub name: ResourceName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Groups resources for permissions about every resource of the type.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ResourceType>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub uris: BTreeSet<ResourceUri>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub scopes: BTreeSet<ResourceScopeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_uri: Option<Url>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, Vec<String>>,
}

impl From<&Resource> for ResourceRepresentation {
    fn from(resource: &Resource) -> Self {
        Self {
            id: Some(resource.id),
            name: resource.name.clone(),
            display_name: resource.display_name.clone(),
            kind: resource.kind.clone(),
            uris: resource.uris.clone(),
            scopes: resource.scopes.clone(),
            icon_uri: resource.icon_uri.clone(),
            attributes: resource.attributes.clone(),
        }
    }
}

impl ResourceRepresentation {
    /// `base` with this representation applied; whether its scopes are the server's is left
    /// to storage.
    #[must_use]
    pub fn apply(self, base: &Resource) -> Resource {
        Resource {
            name: self.name,
            display_name: self.display_name,
            kind: self.kind,
            uris: self.uris,
            scopes: self.scopes,
            icon_uri: self.icon_uri,
            attributes: self.attributes,
            ..base.clone()
        }
    }
}

/// A permission of the resource server: the access it protects is granted when its policies,
/// combined by its strategy, permit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourcePermissionRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ResourcePermissionId>,
    pub name: PermissionName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub protects: Protects,
    /// Policies of the resource server.
    pub policies: BTreeSet<PolicyId>,
    #[serde(default)]
    pub strategy: DecisionStrategy,
}

impl From<&ResourcePermission> for ResourcePermissionRepresentation {
    fn from(permission: &ResourcePermission) -> Self {
        Self {
            id: Some(permission.id),
            name: permission.name.clone(),
            description: permission.description.clone(),
            protects: permission.protects.clone(),
            policies: permission.policies.clone(),
            strategy: permission.strategy,
        }
    }
}

impl ResourcePermissionRepresentation {
    /// `base` with this representation applied: it names policies, scopes for a permission on
    /// scopes, and resources for a selection of some.
    pub fn apply(self, base: &ResourcePermission) -> Validated<ResourcePermission> {
        let refusals = permission_refusals(&self);
        validated(
            ResourcePermission {
                name: self.name,
                description: self.description,
                protects: self.protects,
                policies: self.policies,
                strategy: self.strategy,
                ..base.clone()
            },
            refusals,
        )
    }

    /// The policies the permission names, at their members.
    pub fn references(&self, owner: PolicyOwner) -> Vec<(FieldPath, Reference)> {
        self.policies
            .iter()
            .map(|id| {
                (
                    FieldPath::member(POLICIES).at(id.to_string()),
                    Reference::Policy(owner, *id),
                )
            })
            .collect()
    }
}

fn permission_refusals(permission: &ResourcePermissionRepresentation) -> Refusals {
    let at = FieldPath::member(PROTECTS);
    let selection = |selection: &ResourceSelection, at: FieldPath| match selection {
        ResourceSelection::Only(resources) if resources.is_empty() => {
            Some(Refused::new(at, Invalid::Required))
        }
        ResourceSelection::All | ResourceSelection::Only(_) | ResourceSelection::OfType(_) => None,
    };
    let protects = match &permission.protects {
        Protects::Resources(resources) => vec![selection(resources, at.at(RESOURCES))],
        Protects::Scopes { scopes, resources } => vec![
            scopes
                .is_empty()
                .then(|| Refused::new(at.at(SCOPES).at(SCOPES), Invalid::Required)),
            selection(resources, at.at(SCOPES).at(RESOURCES)),
        ],
    };
    protects
        .into_iter()
        .flatten()
        .chain(
            permission
                .policies
                .is_empty()
                .then(|| Refused::new(FieldPath::member(POLICIES), Invalid::Required)),
        )
        .collect()
}
