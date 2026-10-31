//! Which users an admin's listings show: everyone to those whose roles let them view users,
//! otherwise the users fine-grained permissions let them view and whose roles they supervise.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use kc_authz::{AccessRequest, AdminPermissions, Applicable, Decision, Identity};
use kc_core::{AuthorizationFacts, StoredFacts};
use kc_model::authz::UserAccess;
use kc_model::{GroupId, RoleId, User, UserId, Username};
use kc_storage::{Page, UserQuery};

use crate::auth::{AdminAction, AdminArea, AdminTarget, RoleAuthorizer};
use crate::error::AdminError;
use crate::request::AdminRequest;
use crate::supervision::Supervised;
use crate::vocabulary::limit::{SCAN_BATCH, SCAN_BUDGET};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Which users a listing shows its admin.
pub(crate) enum Visibility {
    Everyone,
    Permitted(Box<Permitted>),
}

/// Users the admin's permissions let them view and whose roles they all supervise.
pub(crate) struct Permitted {
    permissions: AdminPermissions,
    identity: Identity,
    supervised: Supervised,
}

impl Permitted {
    /// What decides which users to show, the applicable permissions evaluated once.
    pub(crate) fn admission(&self) -> Admission<'_> {
        Admission {
            applicable: self.permissions.applying_to(&self.identity),
            supervised: &self.supervised,
        }
    }
}

/// Decides which candidates a filtered listing shows.
pub(crate) struct Admission<'a> {
    applicable: Applicable<'a>,
    supervised: &'a Supervised,
}

impl Admission<'_> {
    fn admits(
        &self,
        user: UserId,
        lineage: Vec<BTreeSet<GroupId>>,
        held: &BTreeSet<RoleId>,
    ) -> bool {
        let request = AccessRequest::User {
            user,
            lineage,
            access: UserAccess::View,
        };
        self.applicable.decide(&request) == Some(Decision::Permit) && self.supervised.covers(held)
    }
}

/// A page of a filtered listing: the users kept, and where the listing continues.
pub(crate) struct Scanned {
    pub(crate) users: Vec<User>,
    pub(crate) after: Option<Username>,
}

/// When reading candidates stops, besides storage having no more.
#[derive(Debug, Clone, Copy)]
enum Until {
    /// This many users are kept, or the budget is spent.
    Kept(usize),
    /// Every candidate is read.
    Exhausted,
}

/// One batch of candidates: those kept, the last one read, and whether storage had no more.
struct Batch {
    kept: Vec<User>,
    last: Option<Username>,
    exhausted: bool,
    read: usize,
}

impl Visibility {
    pub(crate) async fn of<P: Sync>(request: &AdminRequest<P>) -> Result<Self, AdminError> {
        let realm = request.context();
        let viewer = AdminAction::View(AdminArea::Users);
        if RoleAuthorizer::decide(&request.actor, viewer, &AdminTarget::Realm(realm)).is_ok() {
            return Ok(Self::Everyone);
        }
        let identity = Identity::new(request.now);
        if request.actor.realm != realm {
            return Ok(Self::Permitted(Box::new(Permitted {
                permissions: AdminPermissions::default(),
                identity,
                supervised: Supervised::default(),
            })));
        }
        let facts = StoredFacts(request.tx.as_ref());
        let (policies, permissions) = facts.admin_permissions(realm).await?;
        let permissions = AdminPermissions::compile(&policies, permissions).unwrap_or_else(|_| {
            tracing::warn!(realm = %realm.realm_id(), "admin permissions do not compile");
            AdminPermissions::default()
        });
        let identity = facts
            .identity(
                realm,
                request.actor.user_id,
                Some(request.actor.client_id),
                request.now,
            )
            .await?;
        let supervised = Supervised::of(&facts, &request.actor, realm).await?;
        Ok(Self::Permitted(Box::new(Permitted {
            permissions,
            identity,
            supervised,
        })))
    }
}

/// Up to `max` users `query` finds that `admission` admits, reading at most
/// [`SCAN_BUDGET`] candidates; `after` continues the listing while more may follow.
pub(crate) async fn scan<P: Sync>(
    request: &AdminRequest<P>,
    query: UserQuery,
    max: usize,
    admission: &Admission<'_>,
) -> Result<Scanned, AdminError> {
    let until = Until::Kept(max.saturating_add(1));
    let found = pages(request, query, admission, until, Vec::new(), 0).await?;
    let more = found.kept.len() > max;
    let users: Vec<User> = found.kept.into_iter().take(max).collect();
    let after = if more {
        users.last().map(|user| user.username.clone())
    } else if found.exhausted {
        None
    } else {
        found.last
    };
    Ok(Scanned { users, after })
}

/// How many users `query` finds that `admission` admits; reads every candidate.
pub(crate) async fn count<P: Sync>(
    request: &AdminRequest<P>,
    query: UserQuery,
    admission: &Admission<'_>,
) -> Result<u64, AdminError> {
    let found = pages(request, query, admission, Until::Exhausted, Vec::new(), 0).await?;
    Ok(u64::try_from(found.kept.len()).unwrap_or(u64::MAX))
}

/// Batches of `query` until `until` or storage has no more.
fn pages<'a, P: Sync>(
    request: &'a AdminRequest<P>,
    query: UserQuery,
    admission: &'a Admission<'_>,
    until: Until,
    kept: Vec<User>,
    read: usize,
) -> BoxFuture<'a, Result<Batch, AdminError>> {
    Box::pin(async move {
        let batch = batch(request, &query, admission).await?;
        let kept: Vec<User> = kept.into_iter().chain(batch.kept).collect();
        let read = read.saturating_add(batch.read);
        let enough = match until {
            Until::Kept(wanted) => kept.len() >= wanted || read >= SCAN_BUDGET,
            Until::Exhausted => false,
        };
        let done = enough || batch.exhausted;
        if done {
            return Ok(Batch {
                kept,
                last: batch.last,
                exhausted: batch.exhausted,
                read,
            });
        }
        let next = UserQuery {
            after: batch.last.clone(),
            ..query
        };
        pages(request, next, admission, until, kept, read).await
    })
}

/// The next batch of candidates `query` finds, with those `admission` admits.
async fn batch<P: Sync>(
    request: &AdminRequest<P>,
    query: &UserQuery,
    admission: &Admission<'_>,
) -> Result<Batch, AdminError> {
    let realm = request.context();
    let candidates = request
        .tx
        .users()
        .search(realm, query, Page::first(SCAN_BATCH))
        .await?;
    let ids: BTreeSet<UserId> = candidates.iter().map(|user| user.id).collect();
    let facts = StoredFacts(request.tx.as_ref());
    let lineages = facts.lineages(realm, &ids).await?;
    let held = facts.held_roles_of(realm, &ids).await?;
    let read = candidates.len();
    let last = candidates.last().map(|user| user.username.clone());
    let kept = candidates
        .into_iter()
        .filter(|user| {
            admission.admits(
                user.id,
                lineages.get(&user.id).cloned().unwrap_or_default(),
                held.get(&user.id).unwrap_or(&BTreeSet::new()),
            )
        })
        .collect();
    Ok(Batch {
        kept,
        last,
        exhausted: read < usize::try_from(SCAN_BATCH).unwrap_or(usize::MAX),
        read,
    })
}
