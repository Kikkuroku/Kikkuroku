use axum::http::StatusCode;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{AdminResource, EventKind, MembershipType, Organization, OrganizationMember, User};

use super::super::users::{self, UserPath};
use crate::error::AdminError;
use crate::extract::{Ids, Params};
use crate::representation::MembershipOptions;
use crate::request::{AdminRequest, Change, ManageOrganization, ManageOrganizationUsers};
use crate::violation::Refusal;

use super::members::{delete_user, member, membership_event};
use super::{OrganizationPath, find, membership_path};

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
pub(super) async fn join(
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
pub(super) async fn leave(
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
