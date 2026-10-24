//! Admin queries for users by the roles they hold or the groups they belong to, expanded into
//! the sets of roles and groups storage filters by.

use std::collections::BTreeSet;
use std::fmt;

use futures::future::BoxFuture;
use futures::{TryStreamExt, stream};
use kc_model::{GroupId, Realm, RealmContext, RoleId};
use kc_storage::{GroupParent, Holding, Page, StorageError, TenantTransaction};

/// How users hold a role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleHolding {
    /// Mapped to them.
    Direct,
    /// Mapped to them or a group of theirs (or an ancestor of one), directly or through
    /// composites, or contained in the realm's default role.
    Effective,
}

/// Which members of a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupMembers {
    Direct,
    /// Of the group and every group below it.
    Subtree,
}

/// Who holds a role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holders {
    /// Every user: the realm's default role contains the role.
    Everyone,
    Some(Holding),
}

/// How many roles and groups an expansion may reach before it is refused as too broad.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Breadth {
    pub roles: usize,
    pub groups: usize,
}

#[derive(Debug)]
pub enum ExpansionError {
    /// More roles or groups than the breadth allows.
    TooBroad,
    Storage(StorageError),
}

impl fmt::Display for ExpansionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooBroad => f.write_str("the query reaches too many roles or groups"),
            Self::Storage(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ExpansionError {}

impl From<StorageError> for ExpansionError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

/// The users holding `role` of `realm` the way `holding` says.
pub async fn role_holders(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    role: RoleId,
    holding: RoleHolding,
    breadth: Breadth,
) -> Result<Holders, ExpansionError> {
    let ctx = realm.context();
    if holding == RoleHolding::Direct {
        return Ok(Holders::Some(Holding {
            roles: BTreeSet::from([role]),
            groups: BTreeSet::new(),
        }));
    }
    let start = BTreeSet::from([role]);
    let roles = containing_closure(tx, ctx, start.clone(), start, breadth.roles).await?;
    if realm
        .defaults
        .role_id
        .is_some_and(|default| roles.contains(&default))
    {
        return Ok(Holders::Everyone);
    }
    let mapped: BTreeSet<GroupId> = stream::iter(roles.iter().copied().map(Ok))
        .and_then(|role| async move { tx.groups().groups_with_role(ctx, role, Page::ALL).await })
        .try_fold(BTreeSet::new(), |all, groups| async move {
            Ok(all
                .into_iter()
                .chain(groups.into_iter().map(|g| g.id))
                .collect())
        })
        .await?;
    let groups = subtree(tx, ctx, mapped.clone(), mapped, within(breadth.groups)).await?;
    Ok(Holders::Some(Holding { roles, groups }))
}

/// The groups whose members `members` asks for.
pub async fn member_groups(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    group: GroupId,
    members: GroupMembers,
    breadth: Breadth,
) -> Result<BTreeSet<GroupId>, ExpansionError> {
    let group = BTreeSet::from([group]);
    match members {
        GroupMembers::Direct => Ok(group),
        GroupMembers::Subtree => {
            subtree(tx, realm, group.clone(), group, within(breadth.groups)).await
        }
    }
}

/// `seen` and every role containing one of `frontier`, directly or through other composites.
fn containing_closure(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    seen: BTreeSet<RoleId>,
    frontier: BTreeSet<RoleId>,
    limit: usize,
) -> BoxFuture<'_, Result<BTreeSet<RoleId>, ExpansionError>> {
    Box::pin(async move {
        if seen.len() > limit {
            return Err(ExpansionError::TooBroad);
        }
        if frontier.is_empty() {
            return Ok(seen);
        }
        let found = tx.roles().containing(realm, &frontier).await?;
        let next: BTreeSet<RoleId> = found.difference(&seen).copied().collect();
        let seen = seen.union(&next).copied().collect();
        containing_closure(tx, realm, seen, next, limit).await
    })
}

/// `group` and every group below it.
pub async fn group_subtree(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    group: GroupId,
) -> Result<BTreeSet<GroupId>, StorageError> {
    let start = BTreeSet::from([group]);
    subtree(tx, realm, start.clone(), start, |_| Ok(())).await
}

/// Refuses more than `limit` groups as too broad.
fn within(limit: usize) -> impl Fn(usize) -> Result<(), ExpansionError> + Copy + Send + Sync {
    move |count| {
        if count > limit {
            Err(ExpansionError::TooBroad)
        } else {
            Ok(())
        }
    }
}

/// `seen` and every group below one of `frontier`, as long as `bound` accepts their number.
fn subtree<'a, E, B>(
    tx: &'a dyn TenantTransaction,
    realm: RealmContext,
    seen: BTreeSet<GroupId>,
    frontier: BTreeSet<GroupId>,
    bound: B,
) -> BoxFuture<'a, Result<BTreeSet<GroupId>, E>>
where
    E: From<StorageError> + Send + 'a,
    B: Fn(usize) -> Result<(), E> + Copy + Send + Sync + 'a,
{
    Box::pin(async move {
        bound(seen.len())?;
        if frontier.is_empty() {
            return Ok(seen);
        }
        let children: BTreeSet<GroupId> = stream::iter(frontier.into_iter().map(Ok))
            .and_then(|parent| async move {
                tx.groups()
                    .list_children(realm, GroupParent::Group(parent), None, Page::ALL)
                    .await
            })
            .try_fold(
                BTreeSet::new(),
                |all: BTreeSet<GroupId>, children| async move {
                    Ok(all
                        .into_iter()
                        .chain(children.into_iter().map(|g| g.id))
                        .collect())
                },
            )
            .await?;
        let next: BTreeSet<GroupId> = children.difference(&seen).copied().collect();
        let seen = seen.union(&next).copied().collect();
        subtree(tx, realm, seen, next, bound).await
    })
}
