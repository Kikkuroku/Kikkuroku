use std::collections::BTreeSet;

use futures::{StreamExt, TryStreamExt, stream};
use kc_core::group_roles;
use kc_model::{GroupId, Organization, RealmContext, User};
use kc_storage::{StorageResult, TenantTransaction};

use crate::organization::OrganizationSelection;

use super::{GrantedRole, SubjectData, SubjectOrganization};

pub(super) async fn group_paths(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    user: &User,
) -> StorageResult<Vec<String>> {
    let memberships = tx.users().group_memberships(realm, user.id).await?;
    let realm_groups = tx
        .groups()
        .get_many(realm, &memberships)
        .await?
        .into_iter()
        .filter(|group| group.organization_id.is_none());
    stream::iter(realm_groups)
        .then(|group| async move { tx.groups().path(realm, group.id).await })
        .try_filter_map(|path| async move { Ok(path) })
        .try_collect()
        .await
}

/// The user's enabled organizations that `selection` keeps.
pub(crate) async fn organizations(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    user: &User,
    selection: &OrganizationSelection,
) -> StorageResult<Vec<Organization>> {
    let memberships = tx.organizations().memberships_of(realm, user.id).await?;
    stream::iter(memberships)
        .then(|member| async move { tx.organizations().get(realm, member.organization_id).await })
        .try_filter_map(|organization| async move {
            Ok(organization
                .filter(|organization| organization.enabled && selection.keeps(organization)))
        })
        .try_collect()
        .await
}

/// What the user has in the organizations of a token: `granted` are the token's roles.
#[derive(Clone, Copy)]
pub(super) struct Memberships<'a> {
    pub(super) user: &'a User,
    pub(super) granted: &'a [GrantedRole],
    pub(super) needs: &'a BTreeSet<SubjectData>,
}

/// `organizations` with the user's groups in them and the token's roles those groups grant,
/// as far as the mappers need them.
pub(super) async fn with_memberships(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    organizations: Vec<Organization>,
    memberships: Memberships<'_>,
) -> StorageResult<Vec<SubjectOrganization>> {
    let needs_groups = [
        SubjectData::OrganizationGroups,
        SubjectData::OrganizationRoles,
    ]
    .iter()
    .any(|data| memberships.needs.contains(data));
    let groups = if needs_groups {
        let ids = tx
            .users()
            .group_memberships(realm, memberships.user.id)
            .await?;
        tx.groups().get_many(realm, &ids).await?
    } else {
        Vec::new()
    };
    stream::iter(organizations)
        .then(|organization| {
            let own: BTreeSet<GroupId> = groups
                .iter()
                .filter(|group| group.organization_id == Some(organization.id))
                .map(|group| group.id)
                .collect();
            membership(tx, realm, organization, own, memberships)
        })
        .try_collect()
        .await
}

async fn membership(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    organization: Organization,
    groups: BTreeSet<GroupId>,
    memberships: Memberships<'_>,
) -> StorageResult<SubjectOrganization> {
    let Memberships { granted, needs, .. } = memberships;
    let paths = if needs.contains(&SubjectData::OrganizationGroups) {
        stream::iter(groups.iter().copied())
            .then(|group| async move { tx.groups().path(realm, group).await })
            .try_filter_map(|path| async move { Ok(path) })
            .try_collect()
            .await?
    } else {
        Vec::new()
    };
    let roles = if needs.contains(&SubjectData::OrganizationRoles) {
        let ids = group_roles(tx, realm, groups).await?;
        granted
            .iter()
            .filter(|role| ids.contains(&role.id))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    Ok(SubjectOrganization {
        organization,
        groups: paths,
        roles,
    })
}
