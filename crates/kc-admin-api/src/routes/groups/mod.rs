mod changes;
mod queries;
mod role_mappings;
mod tree;

use kc_model::{Group, GroupId};
use schemars::JsonSchema;
use serde::Deserialize;

use super::group_owners::{GroupOwner, owner_route};
use crate::api::{Api, Doc, get, put};
use crate::error::AdminError;
use crate::paging::{PageParams, Paged};
use crate::representation::{GroupRepresentation, RoleRepresentation, UserRepresentation};
use crate::request::AdminRequest;
use crate::vocabulary::{capture, segment};

use self::changes::{create, create_child, remove, update};
use self::queries::{list, members, read};
use self::role_mappings::{grant_role, revoke_role, role_mappings};
use self::tree::{by_path, children};

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct GroupPath {
    pub(super) group: GroupId,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub(super) struct PathLookup {
    /// `/`-separated names from the root; leading and doubled slashes are ignored.
    path: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct GroupFilter {
    /// Case-insensitive substring of the name.
    search: Option<String>,
}

pub(super) fn routes<O: GroupOwner>() -> Api {
    let group =
        |rest: &[&str]| owner_route::<O>(&[&[segment::GROUPS, capture::GROUP], rest].concat());
    Api::new(O::TAG)
        .route(
            &owner_route::<O>(&[segment::GROUP_BY_PATH, capture::PATH]),
            get(
                by_path::<O>,
                Doc::new("Read a group by its path").ok::<GroupRepresentation>(),
            ),
        )
        .route(
            &owner_route::<O>(&[segment::GROUPS]),
            get(
                list::<O>,
                Doc::new("List or search top-level groups, or the topmost groups one may view")
                    .query::<GroupFilter>()
                    .query::<PageParams>()
                    .ok::<Paged<GroupRepresentation>>(),
            )
            .post(
                create::<O>,
                Doc::new("Create a group")
                    .body::<GroupRepresentation>()
                    .created::<GroupRepresentation>(),
            ),
        )
        .route(
            &group(&[]),
            get(
                read::<O>,
                Doc::new("Read a group")
                    .ok::<GroupRepresentation>()
                    .versioned(),
            )
            .put(
                update::<O>,
                Doc::new("Update or move a group")
                    .body::<GroupRepresentation>()
                    .ok::<GroupRepresentation>()
                    .versioned(),
            )
            .delete(
                remove::<O>,
                Doc::new("Delete a group with its subgroups").no_content(),
            ),
        )
        .route(
            &group(&[segment::CHILDREN]),
            get(
                children::<O>,
                Doc::new("List a group's subgroups")
                    .query::<GroupFilter>()
                    .query::<PageParams>()
                    .ok::<Paged<GroupRepresentation>>(),
            )
            .post(
                create_child::<O>,
                Doc::new("Create a subgroup")
                    .body::<GroupRepresentation>()
                    .created::<GroupRepresentation>(),
            ),
        )
        .route(
            &group(&[segment::MEMBERS]),
            get(
                members::<O>,
                Doc::new("List a group's members")
                    .query::<PageParams>()
                    .ok::<Paged<UserRepresentation>>(),
            ),
        )
        .route(
            &group(&[segment::ROLE_MAPPINGS]),
            get(
                role_mappings::<O>,
                Doc::new("List the roles granted to the group").ok::<Vec<RoleRepresentation>>(),
            ),
        )
        .route(
            &group(&[segment::ROLE_MAPPINGS, capture::ROLE]),
            put(
                grant_role::<O>,
                Doc::new("Grant a role to the group").no_content(),
            )
            .delete(
                revoke_role::<O>,
                Doc::new("Revoke a role from the group").no_content(),
            ),
        )
}

/// The group `id` of `owner`.
pub(super) async fn find<O: GroupOwner, P>(
    request: &AdminRequest<P>,
    owner: &O,
    id: GroupId,
) -> Result<Group, AdminError> {
    request
        .tx
        .groups()
        .get(request.context(), id)
        .await?
        .filter(|group| owner.owns(group))
        .ok_or_else(AdminError::not_found)
}
