use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use chrono::Utc;
use kc_core::user_profile::{CustomValidator, ValidatorRegistry};
use kc_core::{EventListener, EventPublisher};
use kc_model::{
    AdminEvent, EventId, EventKind, LoginEvent, ProviderId, Realm, RealmId, Tenant, TenantId,
};
use kc_storage::Store;
use kc_storage_memory::MemoryStore;

use super::*;

const LISTENER: &str = "counting";
const TENANT: &str = "acme";
const REALM: &str = "main";

#[derive(Default)]
struct Counting(AtomicUsize);

#[async_trait]
impl EventListener for Counting {
    async fn on_login_event(&self, _: &LoginEvent) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    async fn on_admin_event(&self, _: &AdminEvent) {}
}

#[tokio::test]
async fn realms_send_their_events_to_the_listeners_they_name() {
    let counting = Arc::new(Counting::default());
    let id = ProviderId::parse(LISTENER).unwrap();
    let extensions = Extensions::default().with_event_listener(id.clone(), counting.clone());
    let store = MemoryStore::new();
    let system = store.begin_system().await.unwrap();
    let tenant = system
        .tenants()
        .create(Tenant::new(
            TenantId::generate(),
            TENANT.parse().unwrap(),
            Utc::now(),
        ))
        .await
        .unwrap()
        .context();
    system.commit().await.unwrap();
    let tx = store.begin(tenant).await.unwrap();
    let realm = Realm::new(RealmId::generate(), tenant, REALM.parse().unwrap());
    let listening = Realm {
        events: kc_model::realm::EventSettings {
            listeners: [id].into(),
            ..realm.events.clone()
        },
        ..realm.clone()
    };
    for realm in [&listening, &realm] {
        let event = LoginEvent::new(
            EventId::generate(),
            realm.context(),
            EventKind::Login,
            Utc::now(),
        );
        extensions
            .events(EventPublisher::default())
            .record_login(tx.as_ref(), realm, event)
            .await
            .unwrap()
            .send()
            .await;
    }
    assert_eq!(counting.0.load(Ordering::SeqCst), 1);
}

const VALIDATOR: &str = "anything-goes";
const VALUE: &str = "value";

struct Accepting;

impl CustomValidator for Accepting {
    fn check(
        &self,
        _: &kc_model::StringMap,
        _: &str,
    ) -> Result<(), kc_core::user_profile::CustomViolation> {
        Ok(())
    }
}

#[test]
fn profile_validators_join_the_built_in_ones_and_reach_imports() {
    let id = ProviderId::parse(VALIDATOR).unwrap();
    let validation = kc_model::realm::Validation::Custom {
        validator: id.clone(),
        config: kc_model::StringMap::new(),
    };
    let accepts = |registry: &ValidatorRegistry| registry.rule(&validation).keeps(VALUE);
    let extensions = Extensions::default().with_profile_validator(id, Arc::new(Accepting));
    assert!(accepts(&extensions.validators()));
    assert!(accepts(&extensions.import_providers().validators));
    assert!(
        !accepts(&Extensions::default().validators()),
        "unregistered validators refuse every value"
    );
}
