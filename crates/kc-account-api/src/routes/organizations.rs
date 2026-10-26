use std::collections::BTreeMap;

use axum::Json;
use futures::future::try_join_all;
use kc_model::Alias;
use kc_openapi::{Doc, get};

use super::route;
use crate::error::AccountError;
use crate::openapi::Api;
use crate::representation::OrganizationRepresentation;
use crate::request::{AccountRequest, ViewProfile};
use crate::vocabulary::{path, tag};

pub(super) fn routes() -> Api {
    Api::new(tag::ORGANIZATIONS).route(
        &route(&[path::ORGANIZATIONS]),
        get(
            list,
            Doc::new("List the organizations the user is a member of")
                .ok::<Vec<OrganizationRepresentation>>(),
        ),
    )
}

/// By alias; empty while the realm has organizations disabled.
async fn list(
    request: AccountRequest<ViewProfile>,
) -> Result<Json<Vec<OrganizationRepresentation>>, AccountError> {
    let ctx = request.realm.context();
    let memberships = if request.realm.organizations_enabled {
        request
            .tx
            .organizations()
            .memberships_of(ctx, request.user.id)
            .await?
    } else {
        Vec::new()
    };
    let organizations = try_join_all(
        memberships
            .iter()
            .map(|member| request.tx.organizations().get(ctx, member.organization_id)),
    )
    .await?;
    request.close().await?;
    let listed: BTreeMap<Alias, OrganizationRepresentation> = organizations
        .iter()
        .zip(&memberships)
        .filter_map(|(organization, member)| {
            organization.as_ref().map(|organization| {
                (
                    organization.alias.clone(),
                    OrganizationRepresentation::of(organization, member),
                )
            })
        })
        .collect();
    Ok(Json(listed.into_values().collect()))
}
