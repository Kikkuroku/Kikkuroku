//! A client's authorization as resource server, as a document refers to it: by name.

use std::collections::BTreeMap;

use kc_model::authz::{Policy, PolicyRule};
use kc_model::resource_server::{
    Protects, Resource, ResourcePermission, ResourceScope, ResourceSelection, ResourceServer,
};
use kc_model::{
    PolicyId, PolicyName, ResourceId, ResourceName, ResourceScopeId, ResourceScopeName,
};

use super::keys::{Keys, keyed};
use crate::transfer::document::{
    AuthorizationDocument, PolicyDocument, ProtectsDocument, ResourceDocument,
    ResourcePermissionDocument, ResourceScopeDocument, RuleDocument, SelectionDocument,
};

/// What a client's resource server holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerContents {
    pub scopes: Vec<ResourceScope>,
    pub resources: Vec<Resource>,
    pub policies: Vec<Policy>,
    pub permissions: Vec<ResourcePermission>,
}

/// The document of a resource server with `settings` holding `held`; aggregates and permissions
/// name the server's policies.
pub(super) fn authorization(
    keys: &Keys,
    settings: ResourceServer,
    held: &ServerContents,
) -> AuthorizationDocument {
    let scopes: BTreeMap<ResourceScopeId, ResourceScopeName> = held
        .scopes
        .iter()
        .map(|scope| (scope.id, scope.name.clone()))
        .collect();
    let resources: BTreeMap<ResourceId, ResourceName> = held
        .resources
        .iter()
        .map(|resource| (resource.id, resource.name.clone()))
        .collect();
    let policies: BTreeMap<PolicyId, PolicyName> = held
        .policies
        .iter()
        .map(|policy| (policy.id, policy.name.clone()))
        .collect();
    let selection = |selection: &ResourceSelection| match selection {
        ResourceSelection::All => SelectionDocument::All,
        ResourceSelection::Only(ids) => SelectionDocument::Only(keyed(&resources, ids)),
        ResourceSelection::OfType(kind) => SelectionDocument::OfType(kind.clone()),
    };
    AuthorizationDocument {
        enforcement: settings.enforcement,
        strategy: settings.strategy,
        registration: settings.registration,
        scopes: held
            .scopes
            .iter()
            .map(|scope| ResourceScopeDocument {
                name: scope.name.clone(),
                display_name: scope.display_name.clone(),
                icon_uri: scope.icon_uri.clone(),
            })
            .collect(),
        resources: held
            .resources
            .iter()
            .map(|resource| ResourceDocument {
                name: resource.name.clone(),
                display_name: resource.display_name.clone(),
                kind: resource.kind.clone(),
                uris: resource.uris.clone(),
                scopes: keyed(&scopes, &resource.scopes),
                icon_uri: resource.icon_uri.clone(),
                attributes: resource.attributes.clone(),
            })
            .collect(),
        policies: held
            .policies
            .iter()
            .map(|policy| server_policy(keys, policy, &policies))
            .collect(),
        permissions: held
            .permissions
            .iter()
            .map(|permission| ResourcePermissionDocument {
                name: permission.name.clone(),
                description: permission.description.clone(),
                protects: match &permission.protects {
                    Protects::Resources(resources) => {
                        ProtectsDocument::Resources(selection(resources))
                    }
                    Protects::Scopes {
                        scopes: ids,
                        resources,
                    } => ProtectsDocument::Scopes {
                        scopes: keyed(&scopes, ids),
                        resources: selection(resources),
                    },
                },
                policies: keyed(&policies, &permission.policies),
                strategy: permission.strategy,
            })
            .collect(),
    }
}

/// `policy` as the realm's policies are written, its aggregate naming the server's policies.
fn server_policy(
    keys: &Keys,
    policy: &Policy,
    policies: &BTreeMap<PolicyId, PolicyName>,
) -> PolicyDocument {
    let written = keys.policy(policy);
    match &policy.rule {
        PolicyRule::Aggregate {
            policies: members,
            strategy,
        } => PolicyDocument {
            rule: RuleDocument::Aggregate {
                policies: keyed(policies, members),
                strategy: *strategy,
            },
            ..written
        },
        _ => written,
    }
}
