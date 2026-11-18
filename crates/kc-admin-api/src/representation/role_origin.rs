use std::collections::BTreeMap;

use kc_core::{RoleOrigin, RoleSource};
use kc_model::{Group, GroupId, GroupName, RoleId};
use schemars::JsonSchema;
use serde::Serialize;

use super::RoleRepresentation;

/// A role the user effectively holds, and the ways they hold it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct HeldRoleRepresentation {
    pub role: RoleRepresentation,
    /// Shortest first, at most 20; empty only when its composites hold more paths than are
    /// followed.
    pub origins: Vec<RoleOriginRepresentation>,
}

/// One way the user holds a role: the source grants the first role of `path`, and each role
/// of the path contains the next as a composite, down to the role held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RoleOriginRepresentation {
    pub source: RoleSourceRepresentation,
    /// With the `group` source: the group whose role mapping it is. The user is a member of it,
    /// or of one of its subgroups.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<GroupReference>,
    pub path: Vec<RoleId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RoleSourceRepresentation {
    /// A role mapping of the user.
    Direct,
    /// A role mapping of a group.
    Group,
    /// The realm's default role, which every user holds.
    Default,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct GroupReference {
    pub id: GroupId,
    pub name: GroupName,
}

impl RoleOriginRepresentation {
    /// `origin`, its group named from `groups`.
    pub(crate) fn of(origin: &RoleOrigin, groups: &BTreeMap<GroupId, Group>) -> Self {
        let (source, group) = match origin.source {
            RoleSource::Direct => (RoleSourceRepresentation::Direct, None),
            RoleSource::Group(id) => (
                RoleSourceRepresentation::Group,
                groups.get(&id).map(|group| GroupReference {
                    id,
                    name: group.name.clone(),
                }),
            ),
            RoleSource::Default => (RoleSourceRepresentation::Default, None),
        };
        Self {
            source,
            group,
            path: origin.path.clone(),
        }
    }
}
