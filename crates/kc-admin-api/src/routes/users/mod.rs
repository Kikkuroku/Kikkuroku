mod changes;
mod federation;
mod filter;
mod impersonation;
mod queries;
mod role_mappings;

use kc_model::{User, UserId};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, get, post, put};
use crate::error::AdminError;
use crate::paging::{PageParams, Paged};
use crate::representation::{
    Count, HeldRoleRepresentation, ImpersonationLinkRepresentation, ImpersonationLinkRequest,
    ProfileMetadataRepresentation, RoleRepresentation, UserRepresentation,
};
use crate::request::AdminRequest;
use crate::vocabulary::{capture, segment, tag};

use self::changes::{create, remove, update};
pub(super) use self::federation::{
    detail as federation_detail, federation_error, locked, provider_grant,
};
use self::filter::UserFilter;
use self::impersonation::impersonate;
use self::queries::{count, list, profile, read};
use self::role_mappings::{
    effective_role_mappings, effective_role_origins, grant_role, revoke_role, role_mappings,
};

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct UserPath {
    pub(super) user: UserId,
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
            &user(&[segment::IMPERSONATION]),
            post(
                impersonate,
                Doc::new(
                    "Impersonate the user: a single-use link that opens a client signed in as them",
                )
                .body::<ImpersonationLinkRequest>()
                .ok::<ImpersonationLinkRepresentation>(),
            ),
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
            &user(&[segment::ROLE_MAPPINGS, segment::EFFECTIVE, segment::ORIGINS]),
            get(
                effective_role_origins,
                Doc::new("List the user's effective roles with the ways they hold each")
                    .ok::<Vec<HeldRoleRepresentation>>(),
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
