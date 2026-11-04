use std::collections::BTreeSet;

use axum::Json;
use axum::http::StatusCode;
use kc_core::user_profile::{NewUser, ProfileTarget};
use kc_core::{MemberDomains, effective_roles};
use kc_federation::{FederationErrorKind, GrantChange, GrantRef, Locked, RoleRef};
use kc_model::{
    AdminResource, Alias, GrantOwner, Invalid, Quota, Refusals, Rule, User, UserId, Violation,
};
use kc_storage::{OriginFilter, UserQuery};
use schemars::JsonSchema;
use serde::Deserialize;
use serde::de::{self, Deserializer};

use super::realm_route;
use super::roles::{RolePath, find_any as find_role};
use crate::api::{Api, Doc, get, put};
use crate::error::AdminError;
use crate::extract::{Body, Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::quota::admit;
use crate::representation::{
    Count, ProfileMetadataRepresentation, RoleRepresentation, UserRepresentation, profile_error,
};
use crate::request::{
    AdminRequest, Change, ManageUser, ManageUsers, MapUserRoles, ViewUser, ViewUsers,
};
use crate::version::{Precondition, Versioned};
use crate::violation::Refusal;
use crate::vocabulary::limit::ATTRIBUTE_FILTERS;
use crate::vocabulary::{capture, segment, separator, tag};

/// Why an attribute filter is malformed.
const ATTRIBUTE_FILTER_FORMAT: &str = "expected whitespace-separated name:value pairs";

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct UserPath {
    pub(super) user: UserId,
}

/// Text filters match case-insensitive substrings, or whole values with `exact`.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct UserFilter {
    /// Matches username, e-mail, first or last name.
    search: Option<String>,
    username: Option<String>,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    exact: Option<bool>,
    enabled: Option<bool>,
    email_verified: Option<bool>,
    service_accounts: Option<bool>,
    origin: Option<OriginParam>,
    /// Whitespace-separated `name:value` pairs, at most [`MAX_ATTRIBUTE_FILTERS`].
    q: Option<AttributeFilter>,
}

/// Where users come from.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum OriginParam {
    /// Created in the realm: neither imported nor service accounts.
    Local,
    /// Imported from any user federation provider.
    Federated,
}

impl From<OriginParam> for OriginFilter {
    fn from(origin: OriginParam) -> Self {
        match origin {
            OriginParam::Local => Self::Local,
            OriginParam::Federated => Self::Federated,
        }
    }
}

/// Attribute pairs that must all be among the user's attribute values.
#[derive(Debug, Default)]
struct AttributeFilter(Vec<(String, String)>);

impl JsonSchema for AttributeFilter {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        stringify!(AttributeFilter).into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "description": "whitespace-separated name:value pairs that must all match"
        })
    }
}

impl<'de> Deserialize<'de> for AttributeFilter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.split_whitespace()
            .map(|pair| {
                pair.split_once(separator::ATTRIBUTE)
                    .filter(|(name, value)| !name.is_empty() && !value.is_empty())
                    .map(|(name, value)| (name.to_owned(), value.to_owned()))
                    .ok_or_else(|| {
                        de::Error::custom(
                            Invalid::Malformed {
                                reason: ATTRIBUTE_FILTER_FORMAT.to_owned(),
                            }
                            .text(),
                        )
                    })
            })
            .collect::<Result<Vec<_>, _>>()
            .and_then(|pairs| {
                ATTRIBUTE_FILTERS
                    .check(&pairs.len())
                    .map_err(|broken| {
                        de::Error::custom(
                            Invalid::TooMany {
                                max: broken.limit(),
                            }
                            .text(),
                        )
                    })
                    .map(|()| Self(pairs))
            })
    }
}

impl From<UserFilter> for UserQuery {
    fn from(filter: UserFilter) -> Self {
        Self {
            search: filter.search,
            username: filter.username,
            email: filter.email,
            first_name: filter.first_name,
            last_name: filter.last_name,
            exact: filter.exact.unwrap_or_default(),
            enabled: filter.enabled,
            email_verified: filter.email_verified,
            attributes: filter.q.unwrap_or_default().0,
            include_service_accounts: filter.service_accounts.unwrap_or_default(),
            origin: filter.origin.map(OriginFilter::from),
            ..Self::default()
        }
    }
}

/// `/admin/v1/realms/{realm}/users/{user}` followed by `rest`.
pub(super) fn user_route(rest: &[&str]) -> String {
    realm_route(&[&[segment::USERS, capture::USER], rest].concat())
}

pub(super) fn routes() -> Api {
    let user = user_route;
    Api::new(tag::USERS)
        .route(
            &realm_route(&[segment::USERS]),
            get(
                list,
                Doc::new("List or search users")
                    .query::<UserFilter>()
                    .query::<PageParams>()
                    .ok::<Paged<UserRepresentation>>(),
            )
            .post(
                create,
                Doc::new("Create a user, validated by the user profile")
                    .body::<UserRepresentation>()
                    .created::<UserRepresentation>(),
            ),
        )
        .route(
            &realm_route(&[segment::USERS, segment::COUNT]),
            get(
                count,
                Doc::new("Count users").query::<UserFilter>().ok::<Count>(),
            ),
        )
        .route(
            &user(&[]),
            get(
                read,
                Doc::new("Read a user")
                    .ok::<UserRepresentation>()
                    .versioned(),
            )
            .put(
                update,
                Doc::new("Update a user")
                    .body::<UserRepresentation>()
                    .ok::<UserRepresentation>()
                    .versioned(),
            )
            .delete(remove, Doc::new("Delete a user").no_content()),
        )
        .route(
            &user(&[segment::PROFILE]),
            get(
                profile,
                Doc::new("Read the user's profile metadata").ok::<ProfileMetadataRepresentation>(),
            ),
        )
        .route(
            &user(&[segment::ROLE_MAPPINGS]),
            get(
                role_mappings,
                Doc::new("List the roles granted to the user directly")
                    .ok::<Vec<RoleRepresentation>>(),
            ),
        )
        .route(
            &user(&[segment::ROLE_MAPPINGS, segment::EFFECTIVE]),
            get(
                effective_role_mappings,
                Doc::new("List the user's effective roles").ok::<Vec<RoleRepresentation>>(),
            ),
        )
        .route(
            &user(&[segment::ROLE_MAPPINGS, capture::ROLE]),
            put(
                grant_role,
                Doc::new("Grant a role to the user").no_content(),
            )
            .delete(
                revoke_role,
                Doc::new("Revoke a role from the user").no_content(),
            ),
        )
}

/// The user `id` of the request's realm.
pub(super) async fn find<P>(request: &AdminRequest<P>, id: UserId) -> Result<User, AdminError> {
    request
        .tx
        .users()
        .get(request.context(), id)
        .await?
        .ok_or_else(AdminError::not_found)
}

/// Aliases of the realm's enabled required actions.
async fn enabled_actions<P>(request: &AdminRequest<P>) -> Result<BTreeSet<Alias>, AdminError> {
    Ok(request
        .tx
        .required_actions()
        .list(request.context())
        .await?
        .into_iter()
        .filter(|action| action.enabled)
        .map(|action| action.alias)
        .collect())
}

async fn list(
    request: AdminRequest<ViewUsers>,
    Params(filter): Params<UserFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<UserRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let users = request
        .tx
        .users()
        .search(request.context(), &filter.into(), paging.probe())
        .await?;
    let page = paging.finish(users, |user| UserRepresentation::of(&user, &request.realm));
    request.close().await?;
    Ok(Json(page))
}

async fn count(
    request: AdminRequest<ViewUsers>,
    Params(filter): Params<UserFilter>,
) -> Result<Json<Count>, AdminError> {
    let count = request
        .tx
        .users()
        .count(request.context(), &filter.into())
        .await?;
    request.close().await?;
    Ok(Json(Count { count }))
}

/// New users get the realm's default required actions and join its default groups.
async fn create(
    request: AdminRequest<ManageUsers>,
    Body(body): Body<UserRepresentation>,
) -> Result<(StatusCode, Json<UserRepresentation>), AdminError> {
    let actions = request
        .tx
        .required_actions()
        .list(request.context())
        .await?;
    let enabled: BTreeSet<Alias> = actions
        .iter()
        .filter(|action| action.enabled)
        .map(|action| action.alias.clone())
        .collect();
    let target = ProfileTarget::New(NewUser {
        id: UserId::generate(),
        realm: request.context(),
        created_at: request.now,
    });
    let unlocked = BTreeSet::new();
    let validators = body
        .checked(
            request.tx.as_ref(),
            target,
            &request.realm,
            (request.state.validators(), &unlocked),
        )
        .await;
    let applied = body.apply(target, &request.realm, &enabled, (&validators, &unlocked))?;
    let defaults = actions
        .into_iter()
        .filter(|action| action.enabled && action.default_action)
        .map(|action| action.alias);
    let adopted = request
        .state
        .federations()
        .adopt(
            request.tx.as_ref(),
            &request.realm,
            defaults.fold(applied, User::with_required_action),
        )
        .await
        .map_err(|err| federation_error(&err))?;
    let quotas = request.state.quotas(&request.tenant);
    admit(request.tx.as_ref(), quotas, Quota::Users, 1).await?;
    let user = request.tx.users().create(adopted).await?;
    for group in &request.realm.defaults.group_ids {
        request
            .tx
            .users()
            .join_group(request.context(), user.id, *group)
            .await?;
    }
    let representation = UserRepresentation::of(&user, &request.realm);
    let id = user.id.to_string();
    let change = Change::create(AdminResource::User, &[segment::USERS, &id])
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

async fn read(
    request: AdminRequest<ViewUser>,
    Ids(path): Ids<UserPath>,
) -> Result<Versioned<UserRepresentation>, AdminError> {
    let user = find(&request, path.user).await?;
    let representation = UserRepresentation::of(&user, &request.realm);
    request.close().await?;
    Versioned::new(representation)
}

async fn update(
    request: AdminRequest<ManageUser>,
    Ids(path): Ids<UserPath>,
    precondition: Precondition,
    Body(body): Body<UserRepresentation>,
) -> Result<Versioned<UserRepresentation>, AdminError> {
    let existing = find(&request, path.user).await?;
    precondition.check(&UserRepresentation::of(&existing, &request.realm))?;
    let actions = enabled_actions(&request).await?;
    let locked = locked(&request, &existing).await?.attributes;
    let target = ProfileTarget::Existing(&existing);
    let validators = body
        .checked(
            request.tx.as_ref(),
            target,
            &request.realm,
            (request.state.validators(), &locked),
        )
        .await;
    let applied = body.apply(target, &request.realm, &actions, (&validators, &locked))?;
    let outside = MemberDomains::of_member(request.tx.as_ref(), &request.realm, &applied)
        .await?
        .check(&applied);
    if let Some(error) = outside {
        return Err(Refusals::from_iter([profile_error(&error)]).into());
    }
    request
        .state
        .federations()
        .write_profile(request.tx.as_ref(), &request.realm, &applied)
        .await
        .map_err(|err| federation_error(&err))?;
    let user = request.tx.users().update(applied).await?;
    let representation = UserRepresentation::of(&user, &request.realm);
    let id = user.id.to_string();
    let change = Change::update(AdminResource::User, &[segment::USERS, &id])
        .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

/// A federation provider's failure as the admin API answers it: the directory refusing a
/// write is the client's to fix, an unreachable one a bad gateway.
fn federation_error(err: &kc_federation::FederationError) -> AdminError {
    match err.kind() {
        FederationErrorKind::Refused => AdminError::invalid_request(err.to_string()),
        FederationErrorKind::Storage => AdminError::internal(),
        _ => AdminError::bad_gateway(err.to_string()),
    }
}

/// Makes `change` of `user`'s roles or groups at their writable provider when one of its
/// mappers translates it back: the owner the realm then keeps the grant under.
pub(super) async fn provider_grant<P>(
    request: &AdminRequest<P>,
    user: &User,
    change: GrantChange,
) -> Result<Option<GrantOwner>, AdminError> {
    request
        .state
        .federations()
        .write_grant(request.tx.as_ref(), &request.realm, user, &change)
        .await
        .map_err(|err| federation_error(&err))
}

/// What the realm may not change of `user`, their federation provider owning it.
pub(super) async fn locked<P>(
    request: &AdminRequest<P>,
    user: &User,
) -> Result<Locked, AdminError> {
    request
        .state
        .federations()
        .locked(request.tx.as_ref(), &request.realm, user)
        .await
        .map_err(|err| federation_error(&err))
}

/// Also deletes credentials, sessions, consents and memberships.
async fn remove(
    request: AdminRequest<ManageUser>,
    Ids(path): Ids<UserPath>,
) -> Result<StatusCode, AdminError> {
    let existing = find(&request, path.user).await?;
    if existing.is_service_account() {
        return Err(AdminError::conflict(&Refusal::ServiceAccount));
    }
    request
        .state
        .federations()
        .delete_user(request.tx.as_ref(), &request.realm, &existing)
        .await
        .map_err(|err| federation_error(&err))?;
    request
        .tx
        .users()
        .delete(request.context(), existing.id)
        .await?;
    let id = existing.id.to_string();
    let change = Change::delete(AdminResource::User, &[segment::USERS, &id]);
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// What administrators may do with the user's profile attributes.
async fn profile(
    request: AdminRequest<ViewUser>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<ProfileMetadataRepresentation>, AdminError> {
    let user = find(&request, path.user).await?;
    let locked = locked(&request, &user).await?.attributes;
    let metadata = ProfileMetadataRepresentation::of(&request.realm, &user, &locked);
    request.close().await?;
    Ok(Json(metadata))
}

/// Roles granted directly.
async fn role_mappings(
    request: AdminRequest<ViewUser>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminError> {
    let user = find(&request, path.user).await?;
    let ids = request
        .tx
        .users()
        .role_mappings(request.context(), user.id)
        .await?;
    let roles = request.tx.roles().get_many(request.context(), &ids).await?;
    request.close().await?;
    Ok(Json(roles.iter().map(RoleRepresentation::from).collect()))
}

/// Direct roles, roles of the user's groups and the realm's default role, with composites.
async fn effective_role_mappings(
    request: AdminRequest<ViewUser>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<Vec<RoleRepresentation>>, AdminError> {
    let user = find(&request, path.user).await?;
    let ids = effective_roles(request.tx.as_ref(), request.context(), user.id).await?;
    let roles = request.tx.roles().get_many(request.context(), &ids).await?;
    request.close().await?;
    Ok(Json(roles.iter().map(RoleRepresentation::from).collect()))
}

/// Idempotent.
async fn grant_role(
    request: AdminRequest<MapUserRoles>,
    Ids(path): Ids<UserPath>,
    Ids(role): Ids<RolePath>,
) -> Result<StatusCode, AdminError> {
    let user = find(&request, path.user).await?;
    let role = find_role(&request, role.role).await?;
    request.may_hand_out([role.id]).await?;
    request.may_supervise([role.id]).await?;
    let granted = GrantChange::Grant(GrantRef::Role(RoleRef::Id(role.id)));
    match provider_grant(&request, &user, granted).await? {
        Some(owner) => {
            request
                .tx
                .users()
                .grant_role_through(request.context(), user.id, role.id, &owner)
                .await?;
        }
        None => {
            request
                .tx
                .users()
                .grant_role(request.context(), user.id, role.id)
                .await?;
        }
    }
    let (user_id, role_id) = (user.id.to_string(), role.id.to_string());
    let change = Change::create(
        AdminResource::RoleMapping,
        &[segment::USERS, &user_id, segment::ROLE_MAPPINGS, &role_id],
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_role(
    request: AdminRequest<MapUserRoles>,
    Ids(path): Ids<UserPath>,
    Ids(role): Ids<RolePath>,
) -> Result<StatusCode, AdminError> {
    let user = find(&request, path.user).await?;
    request.may_hand_out([role.role]).await?;
    request.may_supervise([role.role]).await?;
    let revoked = GrantChange::Revoke(GrantRef::Role(RoleRef::Id(role.role)));
    provider_grant(&request, &user, revoked).await?;
    if !request
        .tx
        .users()
        .revoke_role(request.context(), user.id, role.role)
        .await?
    {
        return Err(AdminError::not_found());
    }
    let (user_id, role_id) = (user.id.to_string(), role.role.to_string());
    let change = Change::delete(
        AdminResource::RoleMapping,
        &[segment::USERS, &user_id, segment::ROLE_MAPPINGS, &role_id],
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
