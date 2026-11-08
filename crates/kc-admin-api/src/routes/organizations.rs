use std::collections::BTreeMap;

use axum::Json;
use axum::http::StatusCode;
use futures::{StreamExt, TryStreamExt, stream};
use kc_core::Reference;
use kc_model::vocabulary::event_detail;
use kc_model::{
    AdminResource, EventKind, FieldPath, LoginEvent, MembershipType, Organization, OrganizationId,
    OrganizationMember, User, UserId,
};
use kc_storage::Page;
use schemars::JsonSchema;
use serde::Deserialize;

use super::realm_route;
use super::users::{self, UserPath};
use crate::api::{Api, Doc, get, put};
use crate::error::AdminError;
use crate::extract::{Body, Ids, Params};
use crate::paging::{PageParams, Paged};
use crate::representation::{
    AdminAppointment, MembershipOptions, OrganizationMemberRepresentation,
    OrganizationRepresentation, UserRepresentation,
};
use crate::request::{
    AdminRequest, Change, ManageOrganization, ManageOrganizationUsers, ManageOrganizations,
    ViewOrganization, ViewOrganizations, ViewUsers,
};
use crate::version::{Precondition, Versioned};
use crate::violation::Refusal;
use crate::vocabulary::{capture, field, segment, tag};

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct OrganizationPath {
    pub(super) organization: OrganizationId,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct OrganizationFilter {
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
async fn check_providers<P: Sync>(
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

async fn list(
    request: AdminRequest<ViewOrganizations>,
    Params(filter): Params<OrganizationFilter>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<OrganizationRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let organizations = request
        .tx
        .organizations()
        .search(request.context(), filter.search.as_deref(), paging.probe())
        .await?;
    request.close().await?;
    Ok(Json(paging.finish(organizations, |organization| {
        OrganizationRepresentation::from(&organization)
    })))
}

/// Refused while the realm has organizations disabled.
async fn create(
    request: AdminRequest<ManageOrganizations>,
    Body(body): Body<OrganizationRepresentation>,
) -> Result<(StatusCode, Json<OrganizationRepresentation>), AdminError> {
    if !request.realm.organizations_enabled {
        return Err(AdminError::conflict(&Refusal::OrganizationsDisabled));
    }
    let base = Organization::new(
        OrganizationId::generate(),
        request.context(),
        body.name.clone(),
        body.alias.clone(),
    );
    let organization = body.apply(base)?;
    check_providers(&request, &organization).await?;
    let organization = request.tx.organizations().create(organization).await?;
    let representation = OrganizationRepresentation::from(&organization);
    let id = organization.id.to_string();
    let change = Change::create(AdminResource::Organization, &[segment::ORGANIZATIONS, &id])
        .with_representation(&representation);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(representation)))
}

async fn read(
    request: AdminRequest<ViewOrganization>,
    Ids(path): Ids<OrganizationPath>,
) -> Result<Versioned<OrganizationRepresentation>, AdminError> {
    let organization = find(&request, path.organization).await?;
    request.close().await?;
    Versioned::new(OrganizationRepresentation::from(&organization))
}

/// The alias cannot change: tokens name organizations by it.
async fn update(
    request: AdminRequest<ManageOrganizations>,
    Ids(path): Ids<OrganizationPath>,
    precondition: Precondition,
    Body(body): Body<OrganizationRepresentation>,
) -> Result<Versioned<OrganizationRepresentation>, AdminError> {
    let existing = find(&request, path.organization).await?;
    precondition.check(&OrganizationRepresentation::from(&existing))?;
    let organization = body.apply(existing)?;
    check_providers(&request, &organization).await?;
    let organization = request.tx.organizations().update(organization).await?;
    let representation = OrganizationRepresentation::from(&organization);
    let id = organization.id.to_string();
    let change = Change::update(AdminResource::Organization, &[segment::ORGANIZATIONS, &id])
        .with_representation(&representation);
    request.commit([change]).await?;
    Versioned::new(representation)
}

/// Also deletes managed members, memberships, invitations and organization groups.
async fn remove(
    request: AdminRequest<ManageOrganizations>,
    Ids(path): Ids<OrganizationPath>,
) -> Result<StatusCode, AdminError> {
    let organization = find(&request, path.organization).await?;
    let members = request
        .tx
        .organizations()
        .members(request.context(), organization.id, Page::ALL)
        .await?;
    let left: Vec<LoginEvent> = members
        .iter()
        .map(|member| membership_event(&request, EventKind::LeaveOrganization, member))
        .collect();
    let managed = members
        .iter()
        .filter(|member| member.membership_type == MembershipType::Managed);
    let deleted_users: Vec<Change> = stream::iter(managed)
        .then(|member| delete_user(&request, member.user_id))
        .try_collect()
        .await?;
    request
        .tx
        .organizations()
        .delete(request.context(), organization.id)
        .await?;
    let id = organization.id.to_string();
    let change = Change::delete(AdminResource::Organization, &[segment::ORGANIZATIONS, &id]);
    request
        .commit_with(deleted_users.into_iter().chain([change]), left)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `kind`, `join_organization` or `leave_organization`, about `member`.
fn membership_event<P>(
    request: &AdminRequest<P>,
    kind: EventKind,
    member: &OrganizationMember,
) -> LoginEvent {
    request.user_event(kind, member.user_id).with_detail(
        event_detail::ORGANIZATION,
        member.organization_id.to_string(),
    )
}

/// Deletes a managed member, unless they hold admin roles the actor does not.
async fn delete_user<P>(request: &AdminRequest<P>, user: UserId) -> Result<Change, AdminError> {
    request.may_manage(user).await?;
    request.tx.users().delete(request.context(), user).await?;
    let id = user.to_string();
    Ok(Change::delete(AdminResource::User, &[segment::USERS, &id]))
}

/// Sorted by user id.
async fn members(
    request: AdminRequest<ViewOrganization>,
    Ids(path): Ids<OrganizationPath>,
    Params(page): Params<PageParams>,
) -> Result<Json<Paged<OrganizationMemberRepresentation>>, AdminError> {
    let paging = page.paging()?;
    let organization = find(&request, path.organization).await?;
    let members = request
        .tx
        .organizations()
        .members(request.context(), organization.id, paging.probe())
        .await?;
    let represented: Vec<OrganizationMemberRepresentation> = stream::iter(members)
        .then(|member| represent_member(&request, member))
        .try_collect()
        .await?;
    request.close().await?;
    Ok(Json(paging.finish(represented, |member| member)))
}

async fn represent_member<P>(
    request: &AdminRequest<P>,
    member: OrganizationMember,
) -> Result<OrganizationMemberRepresentation, AdminError> {
    let user = users::find(request, member.user_id).await?;
    Ok(OrganizationMemberRepresentation {
        user: UserRepresentation::of(&user, &request.realm),
        membership_type: member.membership_type.into(),
        admin: member.admin.map(Into::into),
    })
}

/// The member `user` of `organization`.
async fn member<P>(
    request: &AdminRequest<P>,
    organization: OrganizationId,
    user: UserId,
) -> Result<OrganizationMember, AdminError> {
    request
        .tx
        .organizations()
        .membership(request.context(), organization, user)
        .await?
        .ok_or_else(AdminError::not_found)
}

/// What setting a user's membership in an organization changes.
enum Joining {
    New,
    Unchanged,
    Retyped(OrganizationMember),
}

impl Joining {
    fn of(current: Option<OrganizationMember>, wanted: MembershipType) -> Self {
        match current {
            None => Self::New,
            Some(member) if member.membership_type == wanted => Self::Unchanged,
            Some(member) => Self::Retyped(member.with_membership_type(wanted)),
        }
    }
}

/// Adds the user or changes the membership type; idempotent.
async fn join(
    request: AdminRequest<ManageOrganizationUsers>,
    Ids(path): Ids<OrganizationPath>,
    Ids(user): Ids<UserPath>,
    Params(options): Params<MembershipOptions>,
) -> Result<StatusCode, AdminError> {
    let organization = find(&request, path.organization).await?;
    let user = users::find(&request, user.user).await?;
    if user.is_service_account() {
        return Err(AdminError::conflict(&Refusal::ServiceAccount));
    }
    let wanted = MembershipType::from(options.membership_type);
    let current = request
        .tx
        .organizations()
        .membership(request.context(), organization.id, user.id)
        .await?;
    let path = membership_path(&organization, &user);
    match Joining::of(current, wanted) {
        Joining::Unchanged => request.close().await?,
        Joining::New => {
            request
                .tx
                .organizations()
                .add_member(request.context(), organization.id, user.id, wanted)
                .await?;
            let member = OrganizationMember::new(organization.id, user.id, wanted);
            let joined = membership_event(&request, EventKind::JoinOrganization, &member);
            let change = Change::create(AdminResource::OrganizationMembership, &path);
            request.commit_with([change], vec![joined]).await?;
        }
        Joining::Retyped(member) => {
            request
                .tx
                .organizations()
                .update_member(request.context(), member)
                .await?;
            let change = Change::update(AdminResource::OrganizationMembership, &path);
            request.commit([change]).await?;
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Also leaves the organization's groups; a managed member is deleted.
async fn leave(
    request: AdminRequest<ManageOrganization>,
    Ids(path): Ids<OrganizationPath>,
    Ids(user): Ids<UserPath>,
) -> Result<StatusCode, AdminError> {
    let organization = find(&request, path.organization).await?;
    let user = users::find(&request, user.user).await?;
    let membership = member(&request, organization.id, user.id).await?;
    let left = membership_event(&request, EventKind::LeaveOrganization, &membership);
    let removed = Change::delete(
        AdminResource::OrganizationMembership,
        &membership_path(&organization, &user),
    );
    let changes = match membership.membership_type {
        MembershipType::Managed => vec![removed, delete_user(&request, user.id).await?],
        MembershipType::Unmanaged => {
            leave_groups(&request, &organization, &user).await?;
            request
                .tx
                .organizations()
                .remove_member(request.context(), organization.id, user.id)
                .await?;
            vec![removed]
        }
    };
    request.commit_with(changes, vec![left]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn leave_groups<P>(
    request: &AdminRequest<P>,
    organization: &Organization,
    user: &User,
) -> Result<(), AdminError> {
    let ids = request
        .tx
        .users()
        .group_memberships(request.context(), user.id)
        .await?;
    let groups = request
        .tx
        .groups()
        .get_many(request.context(), &ids)
        .await?;
    let left: Vec<_> = groups
        .iter()
        .filter(|group| group.organization_id == Some(organization.id))
        .collect();
    request
        .may_hand_out_groups(left.iter().map(|group| group.id))
        .await?;
    stream::iter(left)
        .then(|group| async move {
            request
                .tx
                .users()
                .leave_group(request.context(), user.id, group.id)
                .await
        })
        .try_collect::<Vec<bool>>()
        .await?;
    Ok(())
}

/// Idempotent.
async fn appoint(
    request: AdminRequest<ManageOrganization>,
    Ids(path): Ids<OrganizationPath>,
    Ids(user): Ids<UserPath>,
    Body(body): Body<AdminAppointment>,
) -> Result<Json<OrganizationMemberRepresentation>, AdminError> {
    let organization = find(&request, path.organization).await?;
    let user = users::find(&request, user.user).await?;
    let current = member(&request, organization.id, user.id).await?;
    let appointed = current.clone().with_admin(Some(body.access.into()));
    let representation = represent_member(&request, appointed.clone()).await?;
    if appointed == current {
        request.close().await?;
    } else {
        request
            .tx
            .organizations()
            .update_member(request.context(), appointed)
            .await?;
        let change = Change::update(
            AdminResource::OrganizationMembership,
            &administration_path(&organization, &user),
        )
        .with_representation(&representation);
        request.commit([change]).await?;
    }
    Ok(Json(representation))
}

/// 404 for members who are no admins.
async fn dismiss(
    request: AdminRequest<ManageOrganization>,
    Ids(path): Ids<OrganizationPath>,
    Ids(user): Ids<UserPath>,
) -> Result<StatusCode, AdminError> {
    let organization = find(&request, path.organization).await?;
    let user = users::find(&request, user.user).await?;
    let current = member(&request, organization.id, user.id).await?;
    if current.admin.is_none() {
        return Err(AdminError::not_found());
    }
    request
        .tx
        .organizations()
        .update_member(request.context(), current.with_admin(None))
        .await?;
    let change = Change::delete(
        AdminResource::OrganizationMembership,
        &administration_path(&organization, &user),
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn administration_path(organization: &Organization, user: &User) -> Vec<String> {
    membership_path(organization, user)
        .into_iter()
        .chain([segment::ADMINISTRATION.to_owned()])
        .collect()
}

fn membership_path(organization: &Organization, user: &User) -> [String; 4] {
    [
        segment::ORGANIZATIONS.to_owned(),
        organization.id.to_string(),
        segment::MEMBERS.to_owned(),
        user.id.to_string(),
    ]
}

/// The organizations the user is a member of, sorted by name.
async fn of_user(
    request: AdminRequest<ViewUsers>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<Vec<OrganizationRepresentation>>, AdminError> {
    let user = users::find(&request, path.user).await?;
    let memberships = request
        .tx
        .organizations()
        .memberships_of(request.context(), user.id)
        .await?;
    let by_name: BTreeMap<(String, OrganizationId), Organization> = stream::iter(memberships)
        .then(|member| find(&request, member.organization_id))
        .map_ok(|organization| ((organization.name.clone(), organization.id), organization))
        .try_collect()
        .await?;
    request.close().await?;
    Ok(Json(
        by_name
            .values()
            .map(OrganizationRepresentation::from)
            .collect(),
    ))
}
