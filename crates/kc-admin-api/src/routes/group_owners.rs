use async_trait::async_trait;
use kc_model::{Group, GroupId, GroupName, Organization, Realm, RealmContext, User, UserId};
use kc_storage::GroupParent;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::organizations::{self, OrganizationPath};
use super::{realm_route, users};
use crate::auth::AdminTarget;
use crate::error::AdminError;
use crate::request::{
    AdminRequest, ManageGroup, ManageMembership, ManageOrganization, ManageOrganizationUsers,
    ManageUsers, MapGroupRoles, Permission, QueryGroups, ViewGroup, ViewOrganization, ViewUser,
    ViewUsers,
};
use crate::visibility::{self, ShownGroup};
use crate::vocabulary::{capture, segment, tag};

/// What groups belong to, as the admin API reaches it: the realm, or one of its organizations.
/// Each owner sees only its own groups, and only its own members join them.
#[async_trait]
pub(super) trait GroupOwner: Send + Sync + Sized + 'static {
    /// The path parameters naming an owner.
    type Path: DeserializeOwned + Send + 'static;
    /// Listing the owner's top-level groups, or those of its groups the admin may view.
    type List: Permission;
    /// Reading the owner's groups, their members and role mappings.
    type View: Permission;
    /// Reading one group of the owner, which a fine-grained permission may allow.
    type ViewOne: Permission;
    /// Creating the owner's top-level groups and placing groups anywhere.
    type Manage: Permission;
    /// Changing one group of the owner, which a fine-grained permission may allow.
    type ManageOne: Permission;
    /// Granting and revoking the roles of one of the owner's groups.
    type MapRoles: Permission;
    /// Adding one user to one of the owner's groups or removing them.
    type Join: Permission;
    /// Reading one user's memberships in the owner's groups.
    type ViewMemberships: Permission;
    /// Route segments between the realm and the owner's groups.
    const PREFIX: &'static [&'static str];
    /// The collection, below [`Self::PREFIX`], of the users whose memberships the owner manages.
    const USERS: &'static str;
    /// The OpenAPI tag of the owner's group operations.
    const TAG: &'static str;
    /// The OpenAPI tag of its members' group memberships.
    const MEMBERS_TAG: &'static str;

    async fn load<P: Send + Sync>(
        request: &AdminRequest<P>,
        path: Self::Path,
    ) -> Result<Self, AdminError>;

    /// The parent of the owner's top-level groups.
    fn root(&self) -> GroupParent;

    /// A new top-level group of the owner.
    fn group(&self, id: GroupId, realm: RealmContext, name: GroupName) -> Group;

    fn owns(&self, group: &Group) -> bool;

    /// The groups the listing shows an admin acting through fine-grained permissions; `None`
    /// when it shows every top-level group.
    async fn delegated<P: Send + Sync>(
        &self,
        request: &AdminRequest<P>,
    ) -> Result<Option<Vec<ShownGroup>>, AdminError>;

    /// What the permissions of one group of the owner are checked on: the group, or for `None`
    /// the owner's top level.
    fn guard(&self, realm: RealmContext, group: Option<GroupId>) -> AdminTarget;

    /// The owner's resource path below the realm, as recorded in admin events.
    fn resource(&self) -> Vec<String>;

    /// The user `id`, if the owner manages the user's memberships.
    async fn member<P: Send + Sync>(
        &self,
        request: &AdminRequest<P>,
        id: UserId,
    ) -> Result<User, AdminError>;
}

/// The realm itself names no owner beyond the realm in the path.
#[derive(Debug, Deserialize)]
pub(super) struct RealmOwnerPath {}

#[async_trait]
impl GroupOwner for Realm {
    type Path = RealmOwnerPath;
    type List = QueryGroups;
    type View = ViewUsers;
    type ViewOne = ViewGroup;
    type Manage = ManageUsers;
    type ManageOne = ManageGroup;
    type MapRoles = MapGroupRoles;
    type Join = ManageMembership;
    type ViewMemberships = ViewUser;
    const PREFIX: &'static [&'static str] = &[];
    const USERS: &'static str = segment::USERS;
    const TAG: &'static str = tag::GROUPS;
    const MEMBERS_TAG: &'static str = tag::USERS;

    async fn load<P: Send + Sync>(
        request: &AdminRequest<P>,
        _: RealmOwnerPath,
    ) -> Result<Self, AdminError> {
        Ok(request.realm.clone())
    }

    fn root(&self) -> GroupParent {
        GroupParent::Realm
    }

    fn group(&self, id: GroupId, realm: RealmContext, name: GroupName) -> Group {
        Group::new(id, realm, name)
    }

    fn owns(&self, group: &Group) -> bool {
        group.organization_id.is_none()
    }

    async fn delegated<P: Send + Sync>(
        &self,
        request: &AdminRequest<P>,
    ) -> Result<Option<Vec<ShownGroup>>, AdminError> {
        visibility::shown_groups(request).await
    }

    fn guard(&self, realm: RealmContext, group: Option<GroupId>) -> AdminTarget {
        group.map_or(AdminTarget::Realm(realm), |group| AdminTarget::Group {
            realm,
            group,
        })
    }

    fn resource(&self) -> Vec<String> {
        Vec::new()
    }

    async fn member<P: Send + Sync>(
        &self,
        request: &AdminRequest<P>,
        id: UserId,
    ) -> Result<User, AdminError> {
        users::find(request, id).await
    }
}

#[async_trait]
impl GroupOwner for Organization {
    type Path = OrganizationPath;
    type List = ViewOrganization;
    type View = ViewOrganization;
    type ViewOne = ViewOrganization;
    type Manage = ManageOrganization;
    type ManageOne = ManageOrganization;
    type MapRoles = ManageOrganizationUsers;
    type Join = ManageOrganization;
    type ViewMemberships = ViewOrganization;
    const PREFIX: &'static [&'static str] = &[segment::ORGANIZATIONS, capture::ORGANIZATION];
    const USERS: &'static str = segment::MEMBERS;
    const TAG: &'static str = tag::ORGANIZATIONS;
    const MEMBERS_TAG: &'static str = tag::ORGANIZATIONS;

    async fn load<P: Send + Sync>(
        request: &AdminRequest<P>,
        path: OrganizationPath,
    ) -> Result<Self, AdminError> {
        organizations::find(request, path.organization).await
    }

    fn root(&self) -> GroupParent {
        GroupParent::Organization(self.id)
    }

    fn group(&self, id: GroupId, realm: RealmContext, name: GroupName) -> Group {
        Group::new(id, realm, name).in_organization(self.id)
    }

    fn owns(&self, group: &Group) -> bool {
        group.organization_id == Some(self.id)
    }

    async fn delegated<P: Send + Sync>(
        &self,
        _: &AdminRequest<P>,
    ) -> Result<Option<Vec<ShownGroup>>, AdminError> {
        Ok(None)
    }

    fn guard(&self, realm: RealmContext, _: Option<GroupId>) -> AdminTarget {
        AdminTarget::Organization {
            realm,
            organization: self.id,
        }
    }

    fn resource(&self) -> Vec<String> {
        vec![segment::ORGANIZATIONS.to_owned(), self.id.to_string()]
    }

    /// Only members of the organization.
    async fn member<P: Send + Sync>(
        &self,
        request: &AdminRequest<P>,
        id: UserId,
    ) -> Result<User, AdminError> {
        let user = users::find(request, id).await?;
        request
            .tx
            .organizations()
            .membership(request.context(), self.id, user.id)
            .await?
            .map(|_| user)
            .ok_or_else(AdminError::not_found)
    }
}

/// `/admin/v1/realms/{realm}`, the owner's prefix, then `rest`.
pub(super) fn owner_route<O: GroupOwner>(rest: &[&str]) -> String {
    realm_route(&[O::PREFIX, rest].concat())
}

/// The resource path of `owner` below the realm, followed by `rest`.
pub(super) fn owner_path<O: GroupOwner>(owner: &O, rest: &[&str]) -> Vec<String> {
    owner
        .resource()
        .into_iter()
        .chain(rest.iter().map(ToString::to_string))
        .collect()
}
