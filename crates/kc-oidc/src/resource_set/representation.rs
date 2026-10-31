use std::collections::{BTreeMap, BTreeSet};

use kc_model::resource_server::{Resource, ResourceScope};
use kc_model::{ResourceId, ResourceName, ResourceScopeName, ResourceType, ResourceUri};
use serde::{Deserialize, Serialize};
use url::Url;

/// A resource as the resource registration endpoint reads and writes it; its scopes by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceSet {
    /// Read-only.
    #[serde(rename = "_id", default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ResourceId>,
    pub name: ResourceName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ResourceType>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub uris: BTreeSet<ResourceUri>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub resource_scopes: BTreeSet<ResourceScopeName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_uri: Option<Url>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, Vec<String>>,
}

impl ResourceSet {
    /// `resource` with its scopes named from `scopes`.
    pub fn of(resource: &Resource, scopes: &[ResourceScope]) -> Self {
        Self {
            id: Some(resource.id),
            name: resource.name.clone(),
            display_name: resource.display_name.clone(),
            kind: resource.kind.clone(),
            uris: resource.uris.clone(),
            resource_scopes: scopes
                .iter()
                .filter(|scope| resource.scopes.contains(&scope.id))
                .map(|scope| scope.name.clone())
                .collect(),
            icon_uri: resource.icon_uri.clone(),
            attributes: resource.attributes.clone(),
        }
    }

    /// `base` with this representation applied, its scopes found in `scopes` by name.
    pub(super) fn applied(self, base: &Resource, scopes: &[ResourceScope]) -> Resource {
        Resource {
            name: self.name,
            display_name: self.display_name,
            kind: self.kind,
            uris: self.uris,
            scopes: scopes
                .iter()
                .filter(|scope| self.resource_scopes.contains(&scope.name))
                .map(|scope| scope.id)
                .collect(),
            icon_uri: self.icon_uri,
            attributes: self.attributes,
            ..*base
        }
    }
}

/// Which resources a listing returns: every condition given has to hold.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceQuery {
    pub name: Option<ResourceName>,
    pub uri: Option<ResourceUri>,
    #[serde(rename = "type")]
    pub kind: Option<ResourceType>,
    /// Has the scope of this name.
    pub scope: Option<ResourceScopeName>,
    /// Whole resources instead of their ids.
    #[serde(default)]
    pub deep: bool,
    #[serde(default)]
    pub first: usize,
    pub max: Option<usize>,
}

impl ResourceQuery {
    /// Whether `resource`, with its scopes named from `scopes`, matches.
    pub(super) fn matches(&self, resource: &Resource, scopes: &[ResourceScope]) -> bool {
        self.name.as_ref().is_none_or(|name| &resource.name == name)
            && self
                .uri
                .as_ref()
                .is_none_or(|uri| resource.uris.contains(uri))
            && self
                .kind
                .as_ref()
                .is_none_or(|kind| resource.kind.as_ref() == Some(kind))
            && self.scope.as_ref().is_none_or(|name| {
                scopes
                    .iter()
                    .any(|scope| &scope.name == name && resource.scopes.contains(&scope.id))
            })
    }
}

/// What a listing answers: the ids, or with `deep` the resources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum ResourceListing {
    Ids(Vec<ResourceId>),
    Resources(Vec<ResourceSet>),
}
