use super::super::realm_route;
use crate::api::{Api, Doc, get, put};
use crate::paging::{PageParams, Paged};
use crate::representation::{GroupRepresentation, RoleRepresentation, UserRepresentation};
use crate::vocabulary::{capture, segment};

use super::composites::{add_composite, composites, remove_composite};
use super::entries::{create, groups, list, read, remove, update, users};
use super::supervision::{supervise, supervised, unsupervise};
use super::{Owner, RoleFilter};

pub(super) fn owned_by<O: Owner>(base: &[&str]) -> Api {
    let route = |rest: &[&str]| realm_route(&[base, rest].concat());
    Api::new(O::TAG)
        .route(
            &route(&[]),
            get(
                list::<O>,
                Doc::new("List or search roles")
                    .query::<RoleFilter>()
                    .query::<PageParams>()
                    .ok::<Paged<RoleRepresentation>>(),
            )
            .post(
                create::<O>,
                Doc::new("Create a role")
                    .body::<RoleRepresentation>()
                    .created::<RoleRepresentation>(),
            ),
        )
        .route(
            &route(&[capture::ROLE]),
            get(
                read::<O>,
                Doc::new("Read a role")
                    .ok::<RoleRepresentation>()
                    .versioned(),
            )
            .put(
                update::<O>,
                Doc::new("Update a role")
                    .body::<RoleRepresentation>()
                    .ok::<RoleRepresentation>()
                    .versioned(),
            )
            .delete(remove::<O>, Doc::new("Delete a role").no_content()),
        )
        .route(
            &route(&[capture::ROLE, segment::COMPOSITES]),
            get(
                composites::<O>,
                Doc::new("List the role's direct composites").ok::<Vec<RoleRepresentation>>(),
            ),
        )
        .route(
            &route(&[capture::ROLE, segment::USERS]),
            get(
                users::<O>,
                Doc::new("List the users holding the role directly")
                    .query::<PageParams>()
                    .ok::<Paged<UserRepresentation>>(),
            ),
        )
        .route(
            &route(&[capture::ROLE, segment::GROUPS]),
            get(
                groups::<O>,
                Doc::new("List the groups holding the role directly")
                    .query::<PageParams>()
                    .ok::<Paged<GroupRepresentation>>(),
            ),
        )
        .route(
            &route(&[capture::ROLE, segment::COMPOSITES, capture::COMPOSITE]),
            put(add_composite::<O>, Doc::new("Add a composite").no_content()).delete(
                remove_composite::<O>,
                Doc::new("Remove a composite").no_content(),
            ),
        )
        .route(
            &route(&[capture::ROLE, segment::SUPERVISED]),
            get(
                supervised::<O>,
                Doc::new("List the roles the role supervises directly")
                    .ok::<Vec<RoleRepresentation>>(),
            ),
        )
        .route(
            &route(&[capture::ROLE, segment::SUPERVISED, capture::SUPERVISED]),
            put(
                supervise::<O>,
                Doc::new("Let the role supervise another").no_content(),
            )
            .delete(
                unsupervise::<O>,
                Doc::new("Stop the role supervising another").no_content(),
            ),
        )
}
