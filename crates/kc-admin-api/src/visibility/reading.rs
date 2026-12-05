//! Reading the candidates of a filtered listing batch by batch, within a budget of candidates.

use std::collections::BTreeSet;
use std::future::Future;

use futures::{Stream, TryStreamExt, stream};
use kc_core::{AuthorizationFacts, StoredFacts};
use kc_model::validation::{FieldPath, Refused};
use kc_model::{Invalid, User, UserId, Username};
use kc_storage::{Page, UserQuery};

use super::Admission;
use crate::error::AdminError;
use crate::request::AdminRequest;
use crate::vocabulary::limit::{COUNT_BUDGET, SCAN_BATCH, SCAN_BUDGET};

/// A page of a filtered listing: the users kept, and where the listing continues.
pub(crate) struct Scanned {
    pub(crate) users: Vec<User>,
    pub(crate) after: Option<Username>,
}

/// When reading candidates stops, besides storage having no more.
#[derive(Debug, Clone, Copy)]
struct Stop {
    /// This many users are kept.
    kept: usize,
    /// This many candidates are read.
    read: usize,
}

/// One batch of candidates: those kept, the last one read, and whether storage had no more.
struct Batch {
    kept: Vec<User>,
    last: Option<Username>,
    exhausted: bool,
    read: usize,
}

/// Where reading stands before a batch.
struct Progress {
    /// What finds the next batch; none once storage had no more.
    next: Option<UserQuery>,
    kept: usize,
    read: usize,
}

/// The users kept by the batches read, and where the last one ended.
#[derive(Default)]
struct Found {
    kept: Vec<User>,
    last: Option<Username>,
    exhausted: bool,
}

impl Found {
    fn with(self, batch: Batch) -> Self {
        let mut kept = self.kept;
        kept.extend(batch.kept);
        Self {
            kept,
            last: batch.last,
            exhausted: batch.exhausted,
        }
    }
}

/// How many users the batches read kept, and whether storage had no more.
#[derive(Default)]
struct Tally {
    admitted: usize,
    exhausted: bool,
}

/// The batches `source` reads, from `query` on, until storage has no more or `stop`. One batch
/// is read after the other without nesting, so the depth of the future does not grow with the
/// number of candidates.
fn batches<'a, S, F>(
    query: UserQuery,
    stop: Stop,
    source: &'a S,
) -> impl Stream<Item = Result<Batch, AdminError>> + 'a
where
    S: Fn(UserQuery) -> F,
    F: Future<Output = Result<Batch, AdminError>> + 'a,
{
    let start = Progress {
        next: Some(query),
        kept: 0,
        read: 0,
    };
    stream::try_unfold(start, move |progress| async move {
        let enough = progress.kept >= stop.kept || progress.read >= stop.read;
        let Some(query) = progress.next.filter(|_| !enough) else {
            return Ok(None);
        };
        let batch = source(query.clone()).await?;
        let next = Progress {
            next: (!batch.exhausted).then(|| UserQuery {
                after: batch.last.clone(),
                ..query
            }),
            kept: progress.kept.saturating_add(batch.kept.len()),
            read: progress.read.saturating_add(batch.read),
        };
        Ok(Some((batch, next)))
    })
}

/// Up to `max` users `query` finds that `admission` admits, reading at most
/// [`SCAN_BUDGET`] candidates; `after` continues the listing while more may follow.
pub(crate) async fn scan<P: Sync>(
    request: &AdminRequest<P>,
    query: UserQuery,
    max: usize,
    admission: &Admission<'_>,
) -> Result<Scanned, AdminError> {
    let stop = Stop {
        kept: max.saturating_add(1),
        read: SCAN_BUDGET,
    };
    let source = |query| batch(request, query, admission);
    let found = batches(query, stop, &source)
        .try_fold(Found::default(), |found, batch| async move {
            Ok(found.with(batch))
        })
        .await?;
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

/// How many users `query` finds that `admission` admits. Refused as too broad when the query
/// finds more than [`COUNT_BUDGET`] candidates, which are read one batch at a time.
pub(crate) async fn count<P: Sync>(
    request: &AdminRequest<P>,
    query: UserQuery,
    admission: &Admission<'_>,
) -> Result<u64, AdminError> {
    let source = |query| batch(request, query, admission);
    counted(query, COUNT_BUDGET, &source).await
}

/// How many users the batches of `source` keep, unless they hold more than `budget` candidates.
async fn counted<S, F>(query: UserQuery, budget: usize, source: &S) -> Result<u64, AdminError>
where
    S: Fn(UserQuery) -> F,
    F: Future<Output = Result<Batch, AdminError>>,
{
    let stop = Stop {
        kept: usize::MAX,
        read: budget,
    };
    let tally = batches(query, stop, source)
        .try_fold(Tally::default(), |tally, batch| async move {
            Ok(Tally {
                admitted: tally.admitted.saturating_add(batch.kept.len()),
                exhausted: batch.exhausted,
            })
        })
        .await?;
    if tally.exhausted {
        Ok(u64::try_from(tally.admitted).unwrap_or(u64::MAX))
    } else {
        Err(AdminError::validation(vec![Refused::new(
            FieldPath::root(),
            Invalid::TooBroad,
        )]))
    }
}

/// The next batch of candidates `query` finds, with those `admission` admits.
async fn batch<P: Sync>(
    request: &AdminRequest<P>,
    query: UserQuery,
    admission: &Admission<'_>,
) -> Result<Batch, AdminError> {
    let realm = request.context();
    let candidates = request
        .tx
        .users()
        .search(realm, &query, Page::first(SCAN_BATCH))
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use chrono::Utc;
    use kc_model::{RealmId, TenantContext, TenantId};

    use super::*;

    const SIZE: usize = 10;

    /// A source of `total` full batches of `SIZE` candidates, half of them kept, counting how
    /// often it is asked.
    fn serving(
        total: usize,
        asked: &AtomicUsize,
    ) -> impl Fn(UserQuery) -> std::future::Ready<Result<Batch, AdminError>> + '_ {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        move |_| {
            let served = asked.fetch_add(1, Ordering::SeqCst) + 1;
            let user = |index: usize| {
                User::new(
                    UserId::generate(),
                    realm,
                    format!("user-{served}-{index}").parse().unwrap(),
                    Utc::now(),
                )
            };
            std::future::ready(Ok(Batch {
                kept: (0..SIZE / 2).map(user).collect(),
                last: Some(format!("user-{served}").parse().unwrap()),
                exhausted: served >= total,
                read: SIZE,
            }))
        }
    }

    #[tokio::test]
    async fn counting_reads_every_batch_within_its_budget() {
        let asked = AtomicUsize::new(0);
        let source = serving(4, &asked);
        let count = counted(UserQuery::default(), SIZE * 4, &source).await;
        assert_eq!(count.unwrap(), 20);
        assert_eq!(asked.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn counting_stops_at_its_budget_and_is_refused_as_too_broad() {
        let asked = AtomicUsize::new(0);
        let source = serving(1_000, &asked);
        let refused = counted(UserQuery::default(), SIZE * 3, &source)
            .await
            .unwrap_err();
        assert_eq!(
            refused.field_errors(),
            [Refused::new(FieldPath::root(), Invalid::TooBroad)]
        );
        assert_eq!(asked.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn reading_many_batches_does_not_deepen_the_stack() {
        const BATCHES: usize = 20_000;
        const STACK_BYTES: usize = 256 * 1024;
        let counted = std::thread::Builder::new()
            .stack_size(STACK_BYTES)
            .spawn(|| {
                let asked = AtomicUsize::new(0);
                let source = serving(BATCHES, &asked);
                tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap()
                    .block_on(counted(UserQuery::default(), usize::MAX, &source))
                    .unwrap()
            })
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(counted, u64::try_from(BATCHES * SIZE / 2).unwrap());
    }
}
