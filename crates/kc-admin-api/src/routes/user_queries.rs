use axum::Json;
use kc_core::{ExpansionError, GroupMembers, Holders, RoleHolding, member_groups, role_holders};
use kc_crypto::{base64url, from_base64url};
use kc_model::validation::{Refused, validated};
use kc_model::{Invalid, Rule, Username, Violation};
use kc_storage::UserQuery;
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, post};
use crate::error::AdminError;
use crate::extract::{Body, Params};
use crate::representation::{
    Count, GroupMembersRepresentation, RoleHoldingRepresentation, UserCriteria, UserQueryPage,
    UserRepresentation,
};
use crate::request::{AdminRequest, ViewUsers};
use crate::violation::Refusal;
use crate::vocabulary::limit::{
    ATTRIBUTE_FILTERS, DEFAULT_QUERY_PAGE_SIZE, MAX_QUERY_PAGE_SIZE, MIN_PAGE_SIZE, QUERY_BREADTH,
    QUERY_PAGE_SIZES,
};
use crate::vocabulary::{field, segment, tag};

/// Where a query's page starts and how long it is.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct QueryPage {
    /// Users per page, at most 100.
    max: Option<u32>,
    /// Continues the listing a previous page ended.
    cursor: Option<String>,
}

pub(super) fn routes() -> Api {
    Api::new(tag::USERS)
        .route(
            &realm_route(&[segment::USERS, segment::QUERY]),
            post(
                query,
                Doc::new("Find users by fields, roles, groups, links, credentials and origin")
                    .query::<QueryPage>()
                    .body::<UserCriteria>()
                    .ok::<UserQueryPage>(),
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
    Params(page): Params<QueryPage>,
    Body(criteria): Body<UserCriteria>,
) -> Result<Json<UserQueryPage>, AdminError> {
    let max = page.max.unwrap_or(DEFAULT_QUERY_PAGE_SIZE);
    validated(
        (),
        QUERY_PAGE_SIZES.refused(&max, field::MAX, |_| Invalid::OutOfRange {
            min: MIN_PAGE_SIZE.into(),
            max: MAX_QUERY_PAGE_SIZE.into(),
        }),
    )?;
    let after = page.cursor.as_deref().map(position).transpose()?;
    let query = UserQuery {
        after,
        ..storage_query(&request, criteria).await?
    };
    let found = request
        .tx
        .users()
        .search(
            request.context(),
            &query,
            kc_storage::Page::first(max.saturating_add(1)),
        )
        .await?;
    request.close().await?;
    let more = found.len() > max as usize;
    let items: Vec<_> = found.into_iter().take(max as usize).collect();
    let cursor = more
        .then(|| {
            items
                .last()
                .map(|last| base64url(last.username.as_str().as_bytes()))
        })
        .flatten();
    Ok(Json(UserQueryPage {
        items: items.iter().map(UserRepresentation::from).collect(),
        cursor,
    }))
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

/// The username a cursor continues after.
fn position(cursor: &str) -> Result<Username, AdminError> {
    from_base64url(cursor)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|name| Username::parse(&name).ok())
        .ok_or_else(|| refused(field::CURSOR, Refusal::NotACursor))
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
