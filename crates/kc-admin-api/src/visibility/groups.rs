//! The groups a listing shows an admin acting through fine-grained permissions: the topmost
//! group of every part of the group tree the admin may view.

use std::collections::{BTreeMap, BTreeSet};
use std::iter;

use kc_authz::{AccessRequest, Applicable, Decision};
use kc_model::authz::{Effect, Grant, GroupAccess, GroupTargets};
use kc_model::vocabulary::separator::GROUP_PATH;
use kc_model::{Group, GroupId};
use kc_storage::{GroupParent, Page};

use super::Granted;
use crate::error::AdminError;
use crate::request::AdminRequest;

/// A group the admin may view, whose parent they may not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShownGroup {
    pub(crate) group: Group,
    /// Names from the root, those of ancestors the admin may not view included.
    pub(crate) path: String,
}

impl ShownGroup {
    /// Whether the name contains `search`, whatever the case.
    pub(crate) fn matches(&self, search: &str) -> bool {
        let name = self.group.name.as_str().to_lowercase();
        name.contains(&search.to_lowercase())
    }
}

/// The groups the listing shows, sorted by name; `None` when the actor's roles let it view
/// every group.
pub(crate) async fn shown_groups<P: Sync>(
    request: &AdminRequest<P>,
) -> Result<Option<Vec<ShownGroup>>, AdminError> {
    let Some(granted) = Granted::of(request).await? else {
        return Ok(None);
    };
    let applicable = granted.applicable();
    let tree = candidates(request, &applicable).await?;
    Ok(Some(tree.topmost(&applicable)))
}

/// The groups that can be topmost, with their ancestors. A group no permission names is
/// decided as its parent is, unless a permission names the parent; so only named groups, their
/// children and top-level groups can differ from their parents.
async fn candidates<P: Sync>(
    request: &AdminRequest<P>,
    applicable: &Applicable<'_>,
) -> Result<Tree, AdminError> {
    let realm = request.context();
    let groups = request.tx.groups();
    let named = named(applicable);
    let lineage = groups.with_ancestors(realm, named.clone()).await?;
    let known = Tree::of(groups.get_many(realm, &lineage).await?);
    let hidden = named
        .iter()
        .filter(|id| known.0.contains_key(id) && !known.shows(applicable, **id))
        .map(|id| GroupParent::Group(*id));
    let top = permits_every_group(applicable).then_some(GroupParent::Realm);
    let mut tree = known.clone();
    for parent in hidden.chain(top) {
        let children = groups.list_children(realm, parent, None, Page::ALL).await?;
        tree = tree.with(children);
    }
    Ok(tree)
}

/// The groups permissions about viewing groups name, whether they permit or deny it.
fn named(applicable: &Applicable<'_>) -> BTreeSet<GroupId> {
    applicable
        .permissions()
        .filter_map(|permission| viewing(&permission.grant)?.named())
        .flatten()
        .copied()
        .collect()
}

fn permits_every_group(applicable: &Applicable<'_>) -> bool {
    applicable.permissions().any(|permission| {
        permission.effect == Effect::Permit
            && matches!(viewing(&permission.grant), Some(GroupTargets::All))
    })
}

/// The groups `grant` is about, when it is about viewing them.
fn viewing(grant: &Grant) -> Option<&GroupTargets> {
    match grant {
        Grant::Groups { targets, access } if access.contains(&GroupAccess::View) => Some(targets),
        _ => None,
    }
}

/// Groups by id, each with its ancestors.
#[derive(Debug, Clone, Default)]
struct Tree(BTreeMap<GroupId, Group>);

impl Tree {
    fn of(groups: Vec<Group>) -> Self {
        Self::default().with(groups)
    }

    fn with(self, groups: Vec<Group>) -> Self {
        let added = groups.into_iter().map(|group| (group.id, group));
        Self(self.0.into_iter().chain(added).collect())
    }

    /// `group` and its ancestors, nearest first; ends on a stored parent cycle.
    fn lineage(&self, group: GroupId) -> impl Iterator<Item = &Group> {
        iter::successors(self.0.get(&group), |group| {
            group.parent_id.and_then(|parent| self.0.get(&parent))
        })
        .take(self.0.len())
    }

    fn shows(&self, applicable: &Applicable<'_>, group: GroupId) -> bool {
        let request = AccessRequest::Group {
            group,
            ancestors: self.lineage(group).skip(1).map(|above| above.id).collect(),
            access: GroupAccess::View,
        };
        applicable.decide(&request) == Some(Decision::Permit)
    }

    fn path(&self, group: GroupId) -> String {
        self.lineage(group).fold(String::new(), |below, group| {
            format!("{GROUP_PATH}{}{below}", group.name)
        })
    }

    fn topmost(&self, applicable: &Applicable<'_>) -> Vec<ShownGroup> {
        let by_name: BTreeMap<_, _> = self
            .0
            .values()
            .filter(|group| group.organization_id.is_none())
            .filter(|group| self.shows(applicable, group.id))
            .filter(|group| {
                group
                    .parent_id
                    .is_none_or(|parent| !self.shows(applicable, parent))
            })
            .map(|group| ((group.name.as_str(), group.id), group))
            .collect();
        by_name
            .into_values()
            .map(|group| ShownGroup {
                group: group.clone(),
                path: self.path(group.id),
            })
            .collect()
    }
}
