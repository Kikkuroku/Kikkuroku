mod administration;
mod entries;
mod links;
mod members;
mod membership;

use kc_core::Reference;
use kc_model::{FieldPath, Organization, OrganizationId, User};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use crate::api::{Api, Doc, get, put};
use crate::error::AdminError;
use crate::paging::{PageParams, Paged};
use crate::representation::{
    AdminAppointment, MembershipOptions, OrganizationMemberRepresentation,
    OrganizationRepresentation,
};
use crate::request::AdminRequest;
use crate::vocabulary::{capture, field, segment, tag};

use self::administration::{appoint, dismiss};
use self::entries::{create, list, read, remove, update};
use self::members::{members, of_user};
use self::membership::{join, leave};

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct OrganizationPath {
    pub(super) organization: OrganizationId,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct OrganizationFilter {
    /// Case-insensitive substring of the name or alias.
    search: Option<String>,
}

pub(super) fn routes() -> Api {
    let organization = |rest: &[&str]| {
        realm_route(&[&[segment::ORGANIZATIONS, capture::ORGANIZATION], rest].concat())
    };
    Api::new(tag::ORGANIZATIONS)
        .route(
            &realm_route(&[segment::ORGANIZATIONS]),
            get(
                list,
                Doc::new("List or search organizations")
                    .query::<OrganizationFilter>()
                    .query::<PageParams>()
                    .ok::<Paged<OrganizationRepresentation>>(),
            )
            .post(
                create,
                Doc::new("Create an organization")
                    .body::<OrganizationRepresentation>()
                    .created::<OrganizationRepresentation>(),
            ),
        )
        .route(
            &organization(&[]),
            get(
                read,
                Doc::new("Read an organization")
                    .ok::<OrganizationRepresentation>()
                    .versioned(),
            )
            .put(
                update,
                Doc::new("Update an organization")
                    .body::<OrganizationRepresentation>()
                    .ok::<OrganizationRepresentation>()
                    .versioned(),
            )
            .delete(
                remove,
                Doc::new("Delete an organization with its managed members").no_content(),
            ),
        )
        .route(
            &organization(&[segment::MEMBERS]),
            get(
                members,
                Doc::new("List an organization's members")
                    .query::<PageParams>()
                    .ok::<Paged<OrganizationMemberRepresentation>>(),
            ),
        )
        .route(
            &organization(&[segment::MEMBERS, capture::USER]),
            put(
                join,
                Doc::new("Add a user to an organization or change the membership type")
                    .query::<MembershipOptions>()
                    .no_content(),
            )
            .delete(
                leave,
                Doc::new("Remove a member; managed members are deleted").no_content(),
            ),
        )
        .route(
            &organization(&[segment::MEMBERS, capture::USER, segment::ADMINISTRATION]),
            put(
                appoint,
                Doc::new("Make a member an admin of the organization")
                    .body::<AdminAppointment>()
                    .ok::<OrganizationMemberRepresentation>(),
            )
            .delete(
                dismiss,
                Doc::new("End a member's administration of the organization").no_content(),
            ),
        )
        .merge(Api::new(tag::USERS).route(
            &realm_route(&[segment::USERS, capture::USER, segment::ORGANIZATIONS]),
            get(
                of_user,
                Doc::new("List the user's organizations").ok::<Vec<OrganizationRepresentation>>(),
            ),
        ))
}

pub(super) async fn find<P>(
    request: &AdminRequest<P>,
    id: OrganizationId,
) -> Result<Organization, AdminError> {
    request
        .tx
        .organizations()
        .get(request.context(), id)
        .await?
        .ok_or_else(AdminError::not_found)
}

/// Fails unless every identity provider the organization links exists.
pub(super) async fn check_providers<P: Sync>(
    request: &AdminRequest<P>,
    organization: &Organization,
) -> Result<(), AdminError> {
    let named = organization
        .identity_providers
        .keys()
        .map(|id| {
            (
                FieldPath::member(field::IDENTITY_PROVIDERS).at(id.to_string()),
                Reference::IdentityProvider(*id),
            )
        })
        .collect();
    request.known(named).await
}

pub(super) fn administration_path(organization: &Organization, user: &User) -> Vec<String> {
    membership_path(organization, user)
        .into_iter()
        .chain([segment::ADMINISTRATION.to_owned()])
        .collect()
}

pub(super) fn membership_path(organization: &Organization, user: &User) -> [String; 4] {
    [
        segment::ORGANIZATIONS.to_owned(),
        organization.id.to_string(),
        segment::MEMBERS.to_owned(),
        user.id.to_string(),
    ]
}
