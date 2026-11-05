use chrono::{TimeDelta, Utc};
use kc_model::{InstanceId, JobLease, JobName, Tenant, TenantId};

use super::{at, expect_err, parse};
use crate::Store;

fn lease(job: &JobName, holder: InstanceId, minutes: i64) -> JobLease {
    JobLease::new(job.clone(), holder, at() + TimeDelta::minutes(minutes))
}

/// Takes or renews `lease` in a transaction of its own; whether its holder holds it.
async fn acquired(store: &dyn Store, lease: JobLease, minutes_later: i64) -> bool {
    let sys = store.begin_system().await.unwrap();
    let held = sys
        .job_leases()
        .acquire(lease, at() + TimeDelta::minutes(minutes_later))
        .await
        .unwrap();
    sys.commit().await.unwrap();
    held
}

async fn stored(store: &dyn Store, job: &JobName) -> Option<JobLease> {
    let sys = store.begin_system().await.unwrap();
    let lease = sys.job_leases().get(job).await.unwrap();
    sys.rollback().await.unwrap();
    lease
}

pub async fn job_leases(store: &dyn Store) {
    let job: JobName = parse("purge");
    let (first, second) = (InstanceId::generate(), InstanceId::generate());
    assert_eq!(stored(store, &job).await, None);

    assert!(acquired(store, lease(&job, first, 5), 0).await, "free");
    assert_eq!(stored(store, &job).await, Some(lease(&job, first, 5)));
    assert!(!acquired(store, lease(&job, second, 5), 1).await, "held");
    assert_eq!(stored(store, &job).await, Some(lease(&job, first, 5)));
    assert!(acquired(store, lease(&job, first, 10), 4).await, "renewed");
    assert_eq!(stored(store, &job).await, Some(lease(&job, first, 10)));
    assert!(!acquired(store, lease(&job, second, 15), 9).await);
    assert!(
        acquired(store, lease(&job, second, 15), 10).await,
        "expired"
    );
    assert_eq!(stored(store, &job).await, Some(lease(&job, second, 15)));

    let other: JobName = parse("sync");
    assert!(
        acquired(store, lease(&other, first, 5), 11).await,
        "jobs are leased apart"
    );

    let sys = store.begin_system().await.unwrap();
    assert!(!sys.job_leases().release(&job, first).await.unwrap());
    assert!(sys.job_leases().release(&job, second).await.unwrap());
    sys.commit().await.unwrap();
    assert_eq!(stored(store, &job).await, None);
    assert!(
        acquired(store, lease(&job, first, 20), 12).await,
        "released"
    );

    let sys = store.begin_system().await.unwrap();
    sys.job_leases()
        .acquire(lease(&other, second, 30), at())
        .await
        .unwrap();
    sys.rollback().await.unwrap();
    assert_eq!(
        stored(store, &other).await,
        Some(lease(&other, first, 5)),
        "rolled back"
    );
}

/// The losing taker may fail when taking or when committing; leases and tenants are written
/// apart.
pub async fn concurrent_lease_takers_conflict(store: &dyn Store) {
    let job: JobName = parse("purge");
    let (first, second) = (InstanceId::generate(), InstanceId::generate());
    let winner = store.begin_system().await.unwrap();
    let loser = store.begin_system().await.unwrap();
    assert_eq!(winner.job_leases().get(&job).await.unwrap(), None);
    assert_eq!(loser.job_leases().get(&job).await.unwrap(), None);

    assert!(
        winner
            .job_leases()
            .acquire(lease(&job, first, 5), at())
            .await
            .unwrap()
    );
    winner.commit().await.unwrap();
    match loser
        .job_leases()
        .acquire(lease(&job, second, 5), at())
        .await
    {
        Ok(true) => {
            let err = expect_err(loser.commit().await);
            assert!(err.is_retryable(), "unexpected error: {err}");
        }
        Ok(false) => loser.rollback().await.unwrap(),
        Err(err) => assert!(err.is_retryable(), "unexpected error: {err}"),
    }
    assert_eq!(stored(store, &job).await, Some(lease(&job, first, 5)));

    let tenants = store.begin_system().await.unwrap();
    let leases = store.begin_system().await.unwrap();
    tenants
        .tenants()
        .create(Tenant::new(TenantId::generate(), parse("acme"), at()))
        .await
        .unwrap();
    leases
        .job_leases()
        .acquire(lease(&job, first, 10), at())
        .await
        .unwrap();
    tenants.commit().await.unwrap();
    leases.commit().await.unwrap();
    assert_eq!(stored(store, &job).await, Some(lease(&job, first, 10)));
}

pub async fn storage_clock(store: &dyn Store) {
    let leeway = TimeDelta::seconds(2);
    let before = Utc::now();
    let sys = store.begin_system().await.unwrap();
    let clock = sys.clock().await.unwrap();
    sys.rollback().await.unwrap();
    let after = Utc::now();
    assert!(
        clock >= before - leeway && clock <= after + leeway,
        "{clock} is not between {before} and {after}"
    );
}
