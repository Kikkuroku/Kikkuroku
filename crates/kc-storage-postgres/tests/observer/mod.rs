use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{TimeZone, Utc};
use kc_model::{EntityKind, Realm, RealmId, SingleUseEntry, Tenant, TenantId, Timestamp};
use kc_storage::{Access, StorageError, StorageObserver, Store, Work};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id};
use tracing::subscriber::NoSubscriber;
use tracing::{Dispatch, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

use crate::support::{MAX_CONNECTIONS, fresh_store};

const TENANT: &str = "acme";
const REALM: &str = "main";
const CODE: &str = "code";
const SPANS: [&str; 3] = ["begin", "read realm", "commit"];

fn at() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
        .single()
        .expect("valid timestamp")
}

/// Keeps what it observed: the work and whether it failed on a concurrent change.
#[derive(Debug, Default)]
struct Recorder(Mutex<Vec<(Work, bool)>>);

impl Recorder {
    fn observed(&self) -> Vec<(Work, bool)> {
        self.0.lock().unwrap().clone()
    }
}

impl StorageObserver for Recorder {
    fn observe(&self, work: Work, _: Duration, error: Option<&StorageError>) {
        self.0
            .lock()
            .unwrap()
            .push((work, error.is_some_and(StorageError::is_retryable)));
    }
}

#[tokio::test]
async fn begins_operations_and_commits_are_observed() {
    let recorder = Arc::new(Recorder::default());
    let store = fresh_store().await.observed(recorder.clone());
    let sys = store.begin_system().await.unwrap();
    sys.tenants()
        .create(Tenant::new(
            TenantId::generate(),
            TENANT.parse().unwrap(),
            at(),
        ))
        .await
        .unwrap();
    sys.commit().await.unwrap();

    let works: Vec<Work> = recorder
        .observed()
        .into_iter()
        .map(|(work, _)| work)
        .collect();
    assert_eq!(works.first(), Some(&Work::Begin));
    assert!(works.contains(&Work::Operation(EntityKind::Tenant, Access::Write)));
    assert_eq!(works.last(), Some(&Work::Commit));

    let pool = store.pool_stats();
    assert_eq!(pool.max, MAX_CONNECTIONS);
    assert!(pool.open >= 1 && pool.idle <= pool.open, "{pool:?}");
}

#[tokio::test]
async fn conflicts_reach_the_observer() {
    let recorder = Arc::new(Recorder::default());
    let store = fresh_store().await.observed(recorder.clone());
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            TENANT.parse().unwrap(),
            at(),
        ))
        .await
        .unwrap();
    sys.commit().await.unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx
        .realms()
        .create(Realm::new(
            RealmId::generate(),
            tenant.context(),
            REALM.parse().unwrap(),
        ))
        .await
        .unwrap()
        .context();
    tx.single_use()
        .put_if_absent(
            SingleUseEntry::new(realm, CODE, at() + chrono::Duration::hours(1)),
            at(),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let first = store.begin(tenant.context()).await.unwrap();
    let second = store.begin(tenant.context()).await.unwrap();
    second.realms().list().await.unwrap();
    first.single_use().take(realm, CODE, at()).await.unwrap();
    first.commit().await.unwrap();
    assert!(second.single_use().take(realm, CODE, at()).await.is_err());

    assert!(
        recorder.observed().iter().any(|(work, conflict)| {
            *conflict && matches!(work, Work::Operation(EntityKind::SingleUseEntry, _))
        }),
        "{:?}",
        recorder.observed()
    );
}

/// The fields of every span opened, by name, in order.
#[derive(Debug, Clone, Default)]
struct Spans(Arc<Mutex<Vec<BTreeMap<String, String>>>>);

impl Spans {
    fn take(&self) -> Vec<BTreeMap<String, String>> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

struct Fields(BTreeMap<String, String>);

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }
}

impl<S: Subscriber> Layer<S> for Spans {
    fn on_new_span(&self, attributes: &Attributes<'_>, _: &Id, _: Context<'_, S>) {
        let mut fields = Fields(BTreeMap::new());
        attributes.record(&mut fields);
        self.0.lock().unwrap().push(fields.0);
    }
}

#[tokio::test]
async fn storage_work_runs_in_spans_named_by_operation_and_entity() {
    let store = fresh_store().await;
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            TENANT.parse().unwrap(),
            at(),
        ))
        .await
        .unwrap();
    sys.commit().await.unwrap();

    let spans = Spans::default();
    // With one dispatcher alive, tracing caches a callsite's interest from the default of
    // whichever thread registers it, so a concurrent test could cache the storage span as
    // never enabled; with a second one, every registration asks both.
    let _neighbour = Dispatch::new(NoSubscriber::default());
    let _traced =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(spans.clone()));
    let work = || async {
        let tx = store.begin(tenant.context()).await.unwrap();
        tx.realms()
            .get_by_name(&REALM.parse().unwrap())
            .await
            .unwrap();
        tx.commit().await.unwrap();
    };
    work().await;
    let first = spans.take();
    let opened = if first.len() == SPANS.len() {
        first
    } else {
        // A registration begun before the subscribers came in may have stored its interest
        // after they rebuilt it; nothing can disable the span once it is rebuilt again.
        tracing::callsite::rebuild_interest_cache();
        work().await;
        spans.take()
    };

    let names: Vec<&str> = opened
        .iter()
        .map(|span| span["otel.name"].as_str())
        .collect();
    assert_eq!(names, SPANS);
    assert!(opened.iter().all(|span| {
        span["db.system.name"] == "postgresql" && span["tenant_id"] == tenant.id.to_string()
    }));
    assert_eq!(opened[1]["db.operation.name"], "read");
    assert_eq!(opened[1]["db.collection.name"], "realm");
}
