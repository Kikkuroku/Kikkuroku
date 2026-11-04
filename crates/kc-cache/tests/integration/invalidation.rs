use std::future::{self, Future};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{TimeZone, Utc};
use futures::stream::{self, BoxStream, StreamExt};
use kc_cache::{
    BusError, BusNotice, CacheConfig, CachedStore, Invalidation, InvalidationBus, LocalBus,
};
use kc_model::{Realm, RealmContext, RealmId, Tenant, TenantId, Timestamp, User, UserId};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;
use tokio::sync::mpsc;
use tokio_stream::wrappers::UnboundedReceiverStream;

const ATTEMPTS: u32 = 100;
const PAUSE: Duration = Duration::from_millis(10);

fn at() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
        .single()
        .expect("valid timestamp")
}

fn config() -> CacheConfig {
    CacheConfig {
        time_to_live: None,
        user_time_to_live: None,
        ..CacheConfig::default()
    }
}

async fn seed(store: &dyn Store) -> RealmContext {
    let sys = store.begin_system().await.unwrap();
    let tenant = sys
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            "acme".parse().unwrap(),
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
            "main".parse().unwrap(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    realm.context()
}

async fn display_name(store: &dyn Store, realm: RealmContext) -> Option<String> {
    let tx = store.begin(realm.tenant()).await.unwrap();
    tx.realms()
        .get(realm)
        .await
        .unwrap()
        .and_then(|r| r.display_name)
}

async fn rename(store: &dyn Store, realm: RealmContext, name: &str) {
    let tx = store.begin(realm.tenant()).await.unwrap();
    let current = tx.realms().get(realm).await.unwrap().unwrap();
    tx.realms()
        .update(current.with_display_name(name))
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// Whether `probe` yields `expected` within [`ATTEMPTS`] tries [`PAUSE`] apart.
async fn eventually<T: PartialEq, F: Future<Output = T>>(
    expected: &T,
    probe: impl Fn() -> F,
) -> bool {
    stream::iter(0..ATTEMPTS)
        .then(|_| async {
            tokio::time::sleep(PAUSE).await;
            probe().await
        })
        .any(|seen| future::ready(seen == *expected))
        .await
}

/// Two instances over one storage, sharing `bus`; the second applies its invalidations.
fn instances(
    bus: &Arc<dyn InvalidationBus>,
) -> (CachedStore<MemoryStore>, CachedStore<MemoryStore>) {
    let storage = MemoryStore::new();
    let first = CachedStore::with_bus(storage.clone(), config(), Arc::clone(bus));
    let second = CachedStore::with_bus(storage, config(), Arc::clone(bus));
    tokio::spawn(second.apply_invalidations());
    (first, second)
}

#[tokio::test]
async fn writes_through_one_instance_become_visible_through_the_other() {
    let bus: Arc<dyn InvalidationBus> = Arc::new(LocalBus::new());
    let (first, second) = instances(&bus);
    let realm = seed(&first).await;
    assert_eq!(display_name(&second, realm).await, None);

    rename(&first, realm, "Main").await;
    assert!(eventually(&Some("Main".to_owned()), || display_name(&second, realm)).await);
}

#[tokio::test]
async fn instances_without_invalidations_keep_their_entries() {
    let storage = MemoryStore::new();
    let first = CachedStore::new(storage.clone(), config());
    let second = CachedStore::new(storage, config());
    let realm = seed(&first).await;
    assert_eq!(display_name(&second, realm).await, None);

    rename(&first, realm, "Main").await;
    assert_eq!(display_name(&second, realm).await, None);
}

#[tokio::test]
async fn a_full_invalidation_flushes_every_entry() {
    let bus = LocalBus::new();
    let storage = MemoryStore::new();
    let store = CachedStore::with_bus(storage.clone(), config(), Arc::new(bus.clone()));
    tokio::spawn(store.apply_invalidations());
    assert!(eventually(&true, || async { store.coherence().is_following() }).await);
    let realm = seed(&store).await;
    assert_eq!(display_name(&store, realm).await, None);

    rename(&storage, realm, "Main").await;
    assert_eq!(display_name(&store, realm).await, None);
    bus.publish(&[Invalidation::All]).await.unwrap();
    assert!(eventually(&Some("Main".to_owned()), || display_name(&store, realm)).await);
}

#[derive(Debug, Default)]
struct RecordingBus(Mutex<Vec<Vec<Invalidation>>>);

impl RecordingBus {
    fn take(&self) -> Vec<Vec<Invalidation>> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

#[async_trait]
impl InvalidationBus for RecordingBus {
    async fn publish(&self, invalidations: &[Invalidation]) -> Result<(), BusError> {
        self.0.lock().unwrap().push(invalidations.to_vec());
        Ok(())
    }

    fn subscribe(&self) -> BoxStream<'static, BusNotice> {
        stream::empty().boxed()
    }
}

#[tokio::test]
async fn commits_publish_the_scopes_they_wrote() {
    let bus = Arc::new(RecordingBus::default());
    let store = CachedStore::with_bus(MemoryStore::new(), config(), bus.clone());
    let realm = seed(&store).await;
    let (tenant, realm_id) = (realm.tenant_id(), realm.realm_id());
    assert_eq!(
        bus.take(),
        [
            vec![Invalidation::Tenants, Invalidation::Tenant(tenant)],
            vec![
                Invalidation::Tenant(tenant),
                Invalidation::Realm(tenant, realm_id)
            ],
        ]
    );

    let tx = store.begin(realm.tenant()).await.unwrap();
    tx.users()
        .create(User::new(
            UserId::generate(),
            realm,
            "alice".parse().unwrap(),
            at(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(bus.take(), [vec![Invalidation::Users(tenant, realm_id)]]);
    rename(&store, realm, "Draft").await;
    let rolled_back = store.begin(realm.tenant()).await.unwrap();
    let current = rolled_back.realms().get(realm).await.unwrap().unwrap();
    rolled_back
        .realms()
        .update(current.with_display_name("Discarded"))
        .await
        .unwrap();
    rolled_back.rollback().await.unwrap();
    assert_eq!(
        bus.take(),
        [vec![
            Invalidation::Tenant(tenant),
            Invalidation::Realm(tenant, realm_id)
        ]]
    );
}

#[derive(Debug, Default)]
struct FlakyBus {
    refusals: Mutex<u32>,
    published: RecordingBus,
}

#[async_trait]
impl InvalidationBus for FlakyBus {
    async fn publish(&self, invalidations: &[Invalidation]) -> Result<(), BusError> {
        let refused = {
            let mut refusals = self.refusals.lock().unwrap();
            let refused = *refusals > 0;
            *refusals = refusals.saturating_sub(1);
            refused
        };
        if refused {
            return Err(BusError::unavailable(std::io::Error::other("down")));
        }
        self.published.publish(invalidations).await
    }

    fn subscribe(&self) -> BoxStream<'static, BusNotice> {
        stream::empty().boxed()
    }
}

#[tokio::test]
async fn refused_invalidations_go_out_with_the_next_publication() {
    let bus = Arc::new(FlakyBus::default());
    let store = CachedStore::with_bus(MemoryStore::new(), config(), bus.clone());
    let realm = seed(&store).await;
    let (tenant, realm_id) = (realm.tenant_id(), realm.realm_id());
    bus.published.take();

    *bus.refusals.lock().unwrap() = 2;
    rename(&store, realm, "Draft").await;
    store.redeliver().await;
    assert!(bus.published.take().is_empty(), "the bus is still down");
    store.redeliver().await;
    assert_eq!(
        bus.published.take(),
        [vec![
            Invalidation::Tenant(tenant),
            Invalidation::Realm(tenant, realm_id)
        ]]
    );
    store.redeliver().await;
    assert!(bus.published.take().is_empty(), "nothing is left to send");
}

#[tokio::test]
async fn a_started_instance_announces_everything() {
    let bus = Arc::new(RecordingBus::default());
    let store = CachedStore::with_bus(MemoryStore::new(), config(), bus.clone());
    store.announce_start();
    store.redeliver().await;
    assert_eq!(bus.take(), [vec![Invalidation::All]]);
}

/// A bus whose one subscription hears what the test sends.
#[derive(Debug)]
struct ControlledBus(Mutex<Option<mpsc::UnboundedReceiver<BusNotice>>>);

#[async_trait]
impl InvalidationBus for ControlledBus {
    async fn publish(&self, _: &[Invalidation]) -> Result<(), BusError> {
        Ok(())
    }

    fn subscribe(&self) -> BoxStream<'static, BusNotice> {
        self.0.lock().unwrap().take().map_or_else(
            || stream::empty().boxed(),
            |received| UnboundedReceiverStream::new(received).boxed(),
        )
    }
}

#[tokio::test]
async fn reads_bypass_the_cache_while_the_bus_is_not_heard() {
    let (notices, received) = mpsc::unbounded_channel();
    let storage = MemoryStore::new();
    let bus = ControlledBus(Mutex::new(Some(received)));
    let store = CachedStore::with_bus(storage.clone(), config(), Arc::new(bus));
    let realm = seed(&store).await;
    let following = || async { store.coherence().is_following() };
    let named = |name: &str| Some(name.to_owned());

    let applying = tokio::spawn(store.apply_invalidations());
    assert!(!following().await, "until the bus is heard");
    rename(&storage, realm, "Before").await;
    assert_eq!(display_name(&store, realm).await, named("Before"));

    notices
        .send(BusNotice::Invalidated(Invalidation::All))
        .unwrap();
    assert!(eventually(&true, following).await);
    assert_eq!(display_name(&store, realm).await, named("Before"));
    rename(&storage, realm, "Missed").await;
    assert_eq!(display_name(&store, realm).await, named("Before"), "cached");

    notices.send(BusNotice::Lost).unwrap();
    assert!(eventually(&named("Missed"), || display_name(&store, realm)).await);

    notices
        .send(BusNotice::Invalidated(Invalidation::All))
        .unwrap();
    assert!(eventually(&true, following).await);
    drop(notices);
    applying.await.unwrap();
    assert!(!following().await, "once the subscription ended");
}
