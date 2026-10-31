//! The `permission` parameters of a `uma-ticket` request, resolved against the resource
//! server's resources and scopes.

use std::collections::BTreeSet;

use kc_authz::protection::Requested;
use kc_model::resource_server::{Resource, ResourceScope};
use kc_model::{ResourceId, ResourceScopeId};

use crate::error::{OAuthResult, Reason};
use crate::vocabulary::permission_request::{SCOPE_SEPARATOR, SCOPES_SEPARATOR};

/// One `permission` parameter as written: a resource and scopes, either possibly absent.
struct Written<'a> {
    resource: Option<&'a str>,
    scopes: Vec<&'a str>,
}

impl<'a> Written<'a> {
    fn parse(value: &'a str) -> OAuthResult<Self> {
        let (resource, scopes) = value.split_once(SCOPES_SEPARATOR).unwrap_or((value, ""));
        let written = Self {
            resource: Some(resource.trim()).filter(|resource| !resource.is_empty()),
            scopes: scopes
                .split(SCOPE_SEPARATOR)
                .map(str::trim)
                .filter(|scope| !scope.is_empty())
                .collect(),
        };
        if written.resource.is_none() && written.scopes.is_empty() {
            Err(Reason::MalformedPermission(value.to_owned()).into())
        } else {
            Ok(written)
        }
    }
}

/// The resource `written` names, by id or name.
fn resource<'r>(resources: &'r [Resource], written: &str) -> Option<&'r Resource> {
    let id = written.parse::<ResourceId>().ok();
    resources
        .iter()
        .find(|resource| Some(resource.id) == id || resource.name.as_str() == written)
}

/// The scope `written` names, by name or id.
fn scope(scopes: &[ResourceScope], written: &str) -> Option<ResourceScopeId> {
    let id = written.parse::<ResourceScopeId>().ok();
    scopes
        .iter()
        .find(|scope| Some(scope.id) == id || scope.name.as_str() == written)
        .map(|scope| scope.id)
}

/// What `values` ask for; unknown resources are refused first, then unknown scopes.
pub(super) fn requested(
    values: &[&str],
    resources: &[Resource],
    scopes: &[ResourceScope],
) -> OAuthResult<Vec<Requested>> {
    let written: Vec<Written<'_>> = values
        .iter()
        .map(|value| Written::parse(value))
        .collect::<OAuthResult<_>>()?;
    let unknown_resources: Vec<String> = written
        .iter()
        .filter_map(|permission| permission.resource)
        .filter(|name| resource(resources, name).is_none())
        .map(str::to_owned)
        .collect();
    if !unknown_resources.is_empty() {
        return Err(Reason::UnknownResources(unknown_resources).into());
    }
    let unknown_scopes: Vec<String> = written
        .iter()
        .flat_map(|permission| permission.scopes.iter())
        .filter(|name| scope(scopes, name).is_none())
        .map(|name| (*name).to_owned())
        .collect();
    if !unknown_scopes.is_empty() {
        return Err(Reason::UnknownResourceScopes(unknown_scopes).into());
    }
    Ok(written
        .iter()
        .filter_map(|permission| {
            let ids: BTreeSet<ResourceScopeId> = permission
                .scopes
                .iter()
                .filter_map(|name| scope(scopes, name))
                .collect();
            let id = permission
                .resource
                .and_then(|name| resource(resources, name))
                .map(|resource| resource.id);
            match (id, ids.is_empty()) {
                (Some(id), true) => Some(Requested::Resource(id)),
                (Some(id), false) => Some(Requested::ResourceScopes(id, ids)),
                (None, false) => Some(Requested::Scopes(ids)),
                (None, true) => None,
            }
        })
        .collect())
}
