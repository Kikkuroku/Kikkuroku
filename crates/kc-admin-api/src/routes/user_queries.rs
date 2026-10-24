use axum::Json;
use kc_core::{ExpansionError, GroupMembers, Holders, RoleHolding, member_groups, role_holders};
use kc_model::validation::{Refused, validated};
use kc_model::{Invalid, Rule, Username, Violation};
use kc_storage::UserQuery;

use super::realm_route;
use crate::api::{Api, Doc, post};
use crate::error::AdminError;
use crate::extract::{Body, Params};
use crate::paging::{CursorPage, CursorParams, Keyset, QUERY};
use crate::representation::{
    Count, GroupMembersRepresentation, RoleHoldingRepresentation, UserCriteria, UserRepresentation,
};
use crate::request::{AdminRequest, ViewUsers};
use crate::vocabulary::limit::{ATTRIBUTE_FILTERS, QUERY_BREADTH};
use crate::vocabulary::{field, segment, tag};

pub(super) fn routes() -> Api {
    Api::new(tag::USERS)
        .route(
            &realm_route(&[segment::USERS, segment::QUERY]),
            post(
                query,
                Doc::new("Find users by fields, roles, groups, links, credentials and origin")
                    .query::<CursorParams>()
                    .body::<UserCriteria>()
                    .ok::<CursorPage<UserRepresentation>>(),
            ),
        )
        .route(
            &realm_route(&[segment::USERS, segment::QUERY, segment::COUNT]),
            post(
                count,
                Doc::new("Count the users a query finds")
                    .body::<UserCriteria>()
                    .ok::<Count>(),
            ),
        )
}

/// One page of the users `criteria` finds, by username; the cursor continues it.
async fn query(
    request: AdminRequest<ViewUsers>,
    Params(page): Params<CursorParams>,
    Body(criteria): Body<UserCriteria>,
) -> Result<Json<CursorPage<UserRepresentation>>, AdminError> {
    let keyset: Keyset<Username> = page.keyset(QUERY)?;
    let query = UserQuery {
        after: keyset.after.clone(),
        ..storage_query(&request, criteria).await?
    };
    let found = request
        .tx
        .users()
        .search(request.context(), &query, keyset.probe())
        .await?;
    request.close().await?;
    Ok(Json(keyset.finish(
        found,
        |user| user.username.clone(),
        |user| UserRepresentation::from(&user),
    )?))
}

async fn count(
    request: AdminRequest<ViewUsers>,
    Body(criteria): Body<UserCriteria>,
) -> Result<Json<Count>, AdminError> {
    let query = storage_query(&request, criteria).await?;
    let count = request.tx.users().count(request.context(), &query).await?;
    request.close().await?;
    Ok(Json(Count { count }))
}

fn refused(field: &str, violation: impl Violation + 'static) -> AdminError {
    AdminError::validation(vec![Refused::new(field, violation)])
}

/// The storage query `criteria` stands for, with roles and groups expanded and every named
/// entity checked to exist in the realm.
async fn storage_query(
    request: &AdminRequest<ViewUsers>,
    criteria: UserCriteria,
) -> Result<UserQuery, AdminError> {
    validated(
        (),
        ATTRIBUTE_FILTERS.refused(&criteria.attributes.len(), field::ATTRIBUTES, |broken| {
            Invalid::TooMany {
                max: broken.limit(),
            }
        }),
    )?;
    request.known(criteria.references()).await?;
    let tx = request.tx.as_ref();
    let realm = &request.realm;
    let holding = match criteria.role {
        Some(role) => {
            let holding = match role.holding {
                RoleHoldingRepresentation::Direct => RoleHolding::Direct,
                RoleHoldingRepresentation::Effective => RoleHolding::Effective,
            };
            match role_holders(tx, realm, role.id, holding, QUERY_BREADTH)
                .await
                .map_err(|error| expansion(error, field::ROLE))?
            {
                Holders::Everyone => None,
                Holders::Some(holding) => Some(holding),
            }
        }
        None => None,
    };
    let member_of = match criteria.group {
        Some(group) => {
            let members = match group.members {
                GroupMembersRepresentation::Direct => GroupMembers::Direct,
                GroupMembersRepresentation::Subtree => GroupMembers::Subtree,
            };
            Some(
                member_groups(tx, realm.context(), group.id, members, QUERY_BREADTH)
                    .await
                    .map_err(|error| expansion(error, field::GROUP))?,
            )
        }
        None => None,
    };
    Ok(UserQuery {
        search: criteria.search,
        username: criteria.username,
        email: criteria.email,
        first_name: criteria.first_name,
        last_name: criteria.last_name,
        exact: criteria.exact,
        enabled: criteria.enabled,
        email_verified: criteria.email_verified,
        attributes: criteria.attributes.into_iter().collect(),
        include_service_accounts: criteria.service_accounts,
        holding,
        member_of,
        linked_to: criteria.identity_provider,
        organization: criteria.organization,
        credential: criteria.credential,
        federation: criteria.federation,
        after: None,
    })
}

fn expansion(error: ExpansionError, field: &str) -> AdminError {
    match error {
        ExpansionError::TooBroad => refused(field, Invalid::TooBroad),
        ExpansionError::Storage(error) => error.into(),
    }
}
