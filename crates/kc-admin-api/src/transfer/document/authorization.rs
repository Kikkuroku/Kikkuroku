use std::collections::{BTreeMap, BTreeSet};

use kc_model::authz::DecisionStrategy;
use kc_model::resource_server::{Enforcement, ResourceRegistration, ResourceServer};
use kc_model::{
    PermissionName, PolicyName, ResourceName, ResourceScopeName, ResourceType, ResourceUri,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::PolicyDocument;

/// A client's authorization as resource server: its settings and what it holds, referring to
/// each other by name. Its policies name the realm's users, clients, roles, groups, client
/// scopes and organizations by natural key, and only the server's own policies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorizationDocument {
    #[serde(default)]
    pub enforcement: Enforcement,
    #[serde(default)]
    pub strategy: DecisionStrategy,
    #[serde(default)]
    pub registration: ResourceRegistration,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<ResourceScopeDocument>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<ResourceDocument>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<PolicyDocument>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<ResourcePermissionDocument>,
}

impl AuthorizationDocument {
    pub fn settings(&self) -> ResourceServer {
        ResourceServer {
            enforcement: self.enforcement,
            strategy: self.strategy,
            registration: self.registration,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceScopeDocument {
    pub name: ResourceScopeName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_uri: Option<Url>,
}

/// A resource; its scopes by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourceDocument {
    pub name: ResourceName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ResourceType>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub uris: BTreeSet<ResourceUri>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub scopes: BTreeSet<ResourceScopeName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_uri: Option<Url>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, Vec<String>>,
}

/// Which resources a permission is about; resources by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SelectionDocument {
    All,
    Only(BTreeSet<ResourceName>),
    OfType(ResourceType),
}

/// The access a permission protects; scopes by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProtectsDocument {
    Resources(SelectionDocument),
    Scopes {
        scopes: BTreeSet<ResourceScopeName>,
        resources: SelectionDocument,
    },
}

/// A permission; its policies by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResourcePermissionDocument {
    pub name: PermissionName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub protects: ProtectsDocument,
    pub policies: BTreeSet<PolicyName>,
    #[serde(default)]
    pub strategy: DecisionStrategy,
}
