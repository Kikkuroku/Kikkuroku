use std::collections::{BTreeMap, BTreeSet, VecDeque};

use kc_model::{GroupId, RealmContext, RoleId, UserId};
use kc_storage::{StorageResult, TenantTransaction};

use crate::roles::{effective_roles, with_ancestors};

/// The most ways [`role_origins`] lists for one role.
pub const ORIGINS_PER_ROLE: usize = 20;
/// The most partial paths [`role_origins`] follows, so that composite graphs with many
/// diamonds stay cheap to explain.
const PATHS_FOLLOWED: usize = 10_000;

/// What grants a user the first role of an origin's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RoleSource {
    /// A role mapping of the user.
    Direct,
    /// A role mapping of a group the user is a member of, or of one of its ancestors.
    Group(GroupId),
    /// The realm's default role, which every user holds.
    Default,
}

/// One way a user holds a role: `source` grants the first role of `path`, and each role of the
/// path contains the next as a composite; the last is the role held.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RoleOrigin {
    pub source: RoleSource,
    pub path: Vec<RoleId>,
}

/// Every role `roots` grant, with the ways they grant it, shortest first and at most
/// [`ORIGINS_PER_ROLE`] per role. Paths never visit a role twice, so cycles of composites end.
fn origins_of<'a>(
    roots: impl IntoIterator<Item = (RoleSource, RoleId)>,
    composites_of: impl Fn(RoleId) -> Option<&'a BTreeSet<RoleId>>,
) -> BTreeMap<RoleId, Vec<RoleOrigin>> {
    let start: VecDeque<RoleOrigin> = roots
        .into_iter()
        .map(|(source, role)| RoleOrigin {
            source,
            path: vec![role],
        })
        .collect();
    let explored: BTreeMap<(RoleId, usize), RoleOrigin> =
        std::iter::successors(Some(start), |frontier| {
            let next: VecDeque<RoleOrigin> = frontier
                .iter()
                .flat_map(|origin| {
                    let last = origin.path.last().copied();
                    last.and_then(&composites_of)
                        .into_iter()
                        .flatten()
                        .filter(|role| !origin.path.contains(role))
                        .map(|role| RoleOrigin {
                            source: origin.source,
                            path: origin.path.iter().copied().chain([*role]).collect(),
                        })
                })
                .take(PATHS_FOLLOWED)
                .collect();
            (!next.is_empty()).then_some(next)
        })
        .flatten()
        .take(PATHS_FOLLOWED)
        .enumerate()
        .filter_map(|(order, origin)| Some(((*origin.path.last()?, order), origin)))
        .collect();
    let held: BTreeSet<RoleId> = explored.keys().map(|(held, _)| *held).collect();
    held.into_iter()
        .map(|role| {
            let origins = explored
                .range((role, 0)..=(role, usize::MAX))
                .take(ORIGINS_PER_ROLE)
                .map(|(_, origin)| origin.clone())
                .collect();
            (role, origins)
        })
        .collect()
}

/// Every role `user` effectively holds, as [`effective_roles`] finds them, with the ways the
/// user holds it: direct mappings, the mappings of their groups and the groups' ancestors, and
/// the realm's default role, each followed through composites.
pub async fn role_origins(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    user: UserId,
) -> StorageResult<BTreeMap<RoleId, Vec<RoleOrigin>>> {
    let direct = tx.users().role_mappings(realm, user).await?;
    let memberships = tx.users().group_memberships(realm, user).await?;
    let groups = with_ancestors(tx, realm, memberships).await?;
    let from_groups = tx
        .groups()
        .get_many(realm, &groups)
        .await?
        .into_iter()
        .flat_map(|group| {
            group
                .role_mappings
                .into_iter()
                .map(move |role| (RoleSource::Group(group.id), role))
        });
    let default_role = tx
        .realms()
        .get(realm)
        .await?
        .and_then(|r| r.defaults.role_id);
    let roots: BTreeSet<(RoleSource, RoleId)> = direct
        .into_iter()
        .map(|role| (RoleSource::Direct, role))
        .chain(from_groups)
        .chain(default_role.map(|role| (RoleSource::Default, role)))
        .collect();
    let held = effective_roles(tx, realm, user).await?;
    let composites: BTreeMap<RoleId, BTreeSet<RoleId>> = tx
        .roles()
        .get_many(realm, &held)
        .await?
        .into_iter()
        .map(|role| (role.id, role.composites))
        .collect();
    Ok(origins_of(roots, |role| composites.get(&role)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roles<const N: usize>() -> [RoleId; N] {
        std::array::from_fn(|_| RoleId::generate())
    }

    #[test]
    fn origins_follow_composites_from_each_source() {
        let [admin, manage, view, offline, defaults] = roles();
        let group = GroupId::generate();
        let composites = BTreeMap::from([
            (admin, BTreeSet::from([manage, view])),
            (manage, BTreeSet::from([view])),
            (defaults, BTreeSet::from([offline])),
        ]);
        let origins = origins_of(
            [
                (RoleSource::Direct, view),
                (RoleSource::Group(group), admin),
                (RoleSource::Default, defaults),
            ],
            |role| composites.get(&role),
        );
        let paths = |role: RoleId| -> Vec<(RoleSource, Vec<RoleId>)> {
            origins[&role]
                .iter()
                .map(|origin| (origin.source, origin.path.clone()))
                .collect()
        };
        assert_eq!(
            paths(view),
            [
                (RoleSource::Direct, vec![view]),
                (RoleSource::Group(group), vec![admin, view]),
                (RoleSource::Group(group), vec![admin, manage, view]),
            ]
        );
        assert_eq!(
            paths(offline),
            [(RoleSource::Default, vec![defaults, offline])]
        );
        assert_eq!(origins.len(), 5);
    }

    #[test]
    fn cycles_of_composites_end_and_each_role_lists_a_bounded_number_of_origins() {
        let [a, b] = roles();
        let composites = BTreeMap::from([(a, BTreeSet::from([b])), (b, BTreeSet::from([a]))]);
        let origins = origins_of([(RoleSource::Direct, a)], |role| composites.get(&role));
        assert_eq!(origins[&a].len(), 1);
        assert_eq!(origins[&b][0].path, [a, b]);

        let layers: Vec<[RoleId; 2]> = (0..8).map(|_| roles()).collect();
        let root = RoleId::generate();
        let leaf = RoleId::generate();
        let composites: BTreeMap<RoleId, BTreeSet<RoleId>> = std::iter::once(root)
            .map(|role| (role, BTreeSet::from(layers[0])))
            .chain(
                layers
                    .windows(2)
                    .flat_map(|pair| pair[0].map(|role| (role, BTreeSet::from(pair[1])))),
            )
            .chain(layers[7].map(|role| (role, BTreeSet::from([leaf]))))
            .collect();
        let origins = origins_of([(RoleSource::Direct, root)], |role| composites.get(&role));
        assert_eq!(origins[&leaf].len(), ORIGINS_PER_ROLE);
    }
}
