use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{TimeZone, Utc};
use kc_core::{
    EventListener, EventPublisher, EventSink, SinkError, default_keys, provision_tenant,
};
use kc_model::realm::{AdminEventStorage, EventSettings, LoginEventStorage};
use kc_model::{
    AdminActor, AdminEvent, AdminOperation, AdminResource, Event, EventId, EventKind, LoginEvent,
    Realm, RealmId, Tenant, TenantId, Timestamp, UserId,
};
use kc_storage::{AdminEventQuery, LoginEventQuery, Page, Store};
use kc_storage_memory::MemoryStore;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

const NAMED_SINK: &str = "named";
const UNNAMED_SINK: &str = "unnamed";
const GLOBAL_SINK: &str = "global";
const ALL: usize = 10;
const WAKE_WITHIN: Duration = Duration::from_secs(5);

fn at() -> Timestamp {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
        .single()
        .expect("valid timestamp")
}

#[derive(Debug, PartialEq)]
enum Received {
    Login(EventKind),
    Admin(AdminOperation, Option<String>),
}

struct Recorder(UnboundedSender<Received>);

#[async_trait]
impl EventListener for Recorder {
    async fn on_login_event(&self, event: &LoginEvent) {
        self.0.send(Received::Login(event.kind)).unwrap();
    }

    async fn on_admin_event(&self, event: &AdminEvent) {
        self.0
            .send(Received::Admin(
                event.operation,
                event.representation.clone(),
            ))
            .unwrap();
    }
}

struct Accepting;

#[async_trait]
impl EventSink for Accepting {
    async fn deliver(&self, _: &Event) -> Result<(), SinkError> {
        Ok(())
    }
}

fn publisher() -> (EventPublisher, UnboundedReceiver<Received>) {
    let (tx, rx) = unbounded_channel();
    let publisher = EventPublisher::default()
        .with_listener("recorder".parse().unwrap(), Arc::new(Recorder(tx)));
    (publisher, rx)
}

async fn realm_with(store: &MemoryStore, events: EventSettings) -> (Tenant, Realm) {
    let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), at());
    let realm_id = RealmId::generate();
    let keys = default_keys(tenant.context().realm(realm_id), at())
        .await
        .unwrap();
    let (tenant, realm) = provision_tenant(store, tenant, realm_id, "main".parse().unwrap(), keys)
        .await
        .unwrap();
    let tx = store.begin(tenant.context()).await.unwrap();
    let realm = tx.realms().update(Realm { events, ..realm }).await.unwrap();
    tx.commit().await.unwrap();
    (tenant, realm)
}

fn admin_event(realm: &Realm) -> AdminEvent {
    AdminEvent {
        id: EventId::generate(),
        tenant_id: realm.tenant_id,
        realm_id: realm.id,
        time: at(),
        operation: AdminOperation::Create,
        resource: AdminResource::Client,
        resource_path: "clients/app".to_owned(),
        representation: Some("{}".to_owned()),
        actor: AdminActor {
            realm_id: realm.id,
            client_id: None,
            user_id: Some(UserId::generate()),
            ip_address: None,
        },
        error: None,
    }
}

#[tokio::test]
async fn stores_and_dispatches_to_enabled_listeners() {
    let store = MemoryStore::new();
    let events = EventSettings {
        listeners: ["recorder".parse().unwrap()].into(),
        login_events: Some(LoginEventStorage::default()),
        admin_events: None,
    };
    let (tenant, realm) = realm_with(&store, events).await;
    let (publisher, mut received) = publisher();

    let tx = store.begin(tenant.context()).await.unwrap();
    let login = LoginEvent::new(EventId::generate(), realm.context(), EventKind::Login, at());
    let dispatch = publisher
        .record_login(tx.as_ref(), &realm, login.clone())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    dispatch.send().await;

    assert_eq!(
        received.recv().await,
        Some(Received::Login(EventKind::Login))
    );
    let tx = store.begin(tenant.context()).await.unwrap();
    let stored = tx
        .events()
        .login_events(realm.context(), &LoginEventQuery::default(), Page::ALL)
        .await
        .unwrap();
    assert_eq!(stored, [login]);
}

#[tokio::test]
async fn skips_storage_and_listeners_the_realm_does_not_enable() {
    let store = MemoryStore::new();
    let (tenant, realm) = realm_with(&store, EventSettings::default()).await;
    let (publisher, mut received) = publisher();

    let tx = store.begin(tenant.context()).await.unwrap();
    let login = LoginEvent::new(EventId::generate(), realm.context(), EventKind::Login, at());
    let dispatch = publisher
        .record_login(tx.as_ref(), &realm, login)
        .await
        .unwrap();
    let stored = tx
        .events()
        .login_events(realm.context(), &LoginEventQuery::default(), Page::ALL)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    dispatch.send().await;
    drop(publisher);

    assert_eq!(stored, []);
    assert_eq!(received.recv().await, None);
}

#[tokio::test]
async fn admin_representation_is_kept_only_when_configured() {
    let store = MemoryStore::new();
    let events = EventSettings {
        listeners: ["recorder".parse().unwrap()].into(),
        login_events: None,
        admin_events: Some(AdminEventStorage::default()),
    };
    let (tenant, realm) = realm_with(&store, events).await;
    let (publisher, mut received) = publisher();

    let tx = store.begin(tenant.context()).await.unwrap();
    let dispatch = publisher
        .record_admin(tx.as_ref(), &realm, admin_event(&realm))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    dispatch.send().await;

    assert_eq!(
        received.recv().await,
        Some(Received::Admin(AdminOperation::Create, None))
    );
    let tx = store.begin(tenant.context()).await.unwrap();
    let stored = tx
        .events()
        .admin_events(realm.context(), &AdminEventQuery::default(), Page::ALL)
        .await
        .unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].representation, None);
}

#[tokio::test]
async fn listeners_of_every_realm_receive_what_no_listener_is_named_for() {
    let store = MemoryStore::new();
    let (tenant, realm) = realm_with(&store, EventSettings::default()).await;
    let (sender, mut received) = unbounded_channel();
    let publisher = EventPublisher::default().with_listener_everywhere(Arc::new(Recorder(sender)));

    let tx = store.begin(tenant.context()).await.unwrap();
    let login = LoginEvent::new(
        EventId::generate(),
        realm.context(),
        EventKind::Logout,
        at(),
    );
    let logged = publisher
        .record_login(tx.as_ref(), &realm, login)
        .await
        .unwrap();
    let administered = publisher
        .record_admin(tx.as_ref(), &realm, admin_event(&realm))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    logged.send().await;
    administered.send().await;

    assert_eq!(
        received.recv().await,
        Some(Received::Login(EventKind::Logout))
    );
    assert!(matches!(
        received.recv().await,
        Some(Received::Admin(AdminOperation::Create, _))
    ));
}

#[tokio::test]
async fn events_are_queued_for_named_sinks_and_sinks_of_every_realm() {
    let store = MemoryStore::new();
    let events = EventSettings {
        listeners: [NAMED_SINK.parse().unwrap()].into(),
        ..EventSettings::default()
    };
    let (tenant, realm) = realm_with(&store, events).await;
    let publisher = EventPublisher::default()
        .with_sink(NAMED_SINK.parse().unwrap(), Arc::new(Accepting))
        .with_sink(UNNAMED_SINK.parse().unwrap(), Arc::new(Accepting))
        .with_sink_everywhere(GLOBAL_SINK.parse().unwrap(), Arc::new(Accepting));

    let tx = store.begin(tenant.context()).await.unwrap();
    let event = admin_event(&realm);
    let dispatch = publisher
        .record_admin(tx.as_ref(), &realm, event.clone())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    dispatch.send().await;
    tokio::time::timeout(WAKE_WITHIN, publisher.queued())
        .await
        .expect("sending the dispatch wakes the delivery");

    let tx = store.begin(tenant.context()).await.unwrap();
    let queued = tx.outgoing_events().due(at(), ALL).await.unwrap();
    let sinks: BTreeSet<&str> = queued.iter().map(|entry| entry.sink.as_str()).collect();
    assert_eq!(sinks, [GLOBAL_SINK, NAMED_SINK].into());
    let recorded = Event::Admin(AdminEvent {
        representation: None,
        ..event
    });
    assert!(queued.iter().all(|entry| entry.event == recorded));
}
