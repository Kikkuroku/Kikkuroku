use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{AdminEvent, LoginEvent, ProviderId, Realm};
use kc_storage::{StorageResult, TenantTransaction};

/// Receives events after the transaction that produced them committed.
#[async_trait]
pub trait EventListener: Send + Sync {
    /// Runs within the transaction that records `event` of `realm`, before it commits, e.g.
    /// to queue e-mails that go out only with it; a failure fails that transaction. Does
    /// nothing unless a listener needs it.
    async fn within(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        event: &LoginEvent,
    ) -> StorageResult<()> {
        let _ = (tx, realm, event);
        Ok(())
    }

    async fn on_login_event(&self, event: &LoginEvent);
    async fn on_admin_event(&self, event: &AdminEvent);
}

/// Logs every event through `tracing`.
#[derive(Debug, Clone, Copy, Default)]
pub struct LoggingListener;

#[async_trait]
impl EventListener for LoggingListener {
    async fn on_login_event(&self, event: &LoginEvent) {
        tracing::info!(
            kind = ?event.kind,
            realm = %event.realm_id,
            user = ?event.user_id,
            client = ?event.client_id,
            error = ?event.error,
            "login event"
        );
    }

    async fn on_admin_event(&self, event: &AdminEvent) {
        tracing::info!(
            operation = ?event.operation,
            resource = ?event.resource,
            path = %event.resource_path,
            realm = %event.realm_id,
            error = ?event.error,
            "admin event"
        );
    }
}

/// Stores events as the realm configures and hands them to the realm's listeners and to the
/// listeners of every realm.
#[derive(Clone, Default)]
pub struct EventPublisher {
    listeners: BTreeMap<ProviderId, Arc<dyn EventListener>>,
    everywhere: Vec<Arc<dyn EventListener>>,
}

impl EventPublisher {
    /// A listener realms may name.
    #[must_use]
    pub fn with_listener(self, id: ProviderId, listener: Arc<dyn EventListener>) -> Self {
        let listeners = self.listeners.into_iter().chain([(id, listener)]).collect();
        Self { listeners, ..self }
    }

    /// A listener of every realm's events, whatever the realm names.
    #[must_use]
    pub fn with_listener_everywhere(self, listener: Arc<dyn EventListener>) -> Self {
        let everywhere = self.everywhere.into_iter().chain([listener]).collect();
        Self { everywhere, ..self }
    }

    /// Stores `event` within `tx` when the realm stores login events and lets the realm's
    /// listeners act within `tx`. Send the returned dispatch after `tx` committed.
    pub async fn record_login(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        event: LoginEvent,
    ) -> StorageResult<Dispatch> {
        if realm.events.login_events.is_some() {
            tx.events().store_login(event.clone()).await?;
        }
        let listeners = self.listeners_of(realm);
        stream::iter(&listeners)
            .map(Ok)
            .try_for_each(|listener| listener.within(tx, realm, &event))
            .await?;
        Ok(Dispatch {
            listeners,
            event: Event::Login(event),
        })
    }

    /// Like [`EventPublisher::record_login`]; drops the representation unless the realm keeps it.
    pub async fn record_admin(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        event: AdminEvent,
    ) -> StorageResult<Dispatch> {
        let keep_representation = realm
            .events
            .admin_events
            .as_ref()
            .is_some_and(|s| s.include_representation);
        let event = AdminEvent {
            representation: event.representation.filter(|_| keep_representation),
            ..event
        };
        if realm.events.admin_events.is_some() {
            tx.events().store_admin(event.clone()).await?;
        }
        Ok(Dispatch {
            listeners: self.listeners_of(realm),
            event: Event::Admin(event),
        })
    }

    fn listeners_of(&self, realm: &Realm) -> Vec<Arc<dyn EventListener>> {
        self.everywhere
            .iter()
            .chain(
                realm
                    .events
                    .listeners
                    .iter()
                    .filter_map(|id| self.listeners.get(id)),
            )
            .cloned()
            .collect()
    }
}

impl fmt::Debug for EventPublisher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventPublisher")
            .field("listeners", &self.listeners.keys().collect::<Vec<_>>())
            .field("everywhere", &self.everywhere.len())
            .finish()
    }
}

/// An event waiting to be delivered to listeners.
#[must_use = "events reach listeners only when sent"]
pub struct Dispatch {
    listeners: Vec<Arc<dyn EventListener>>,
    event: Event,
}

enum Event {
    Login(LoginEvent),
    Admin(AdminEvent),
}

impl Dispatch {
    pub async fn send(self) {
        for listener in &self.listeners {
            match &self.event {
                Event::Login(event) => listener.on_login_event(event).await,
                Event::Admin(event) => listener.on_admin_event(event).await,
            }
        }
    }
}

impl fmt::Debug for Dispatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dispatch")
            .field("listeners", &self.listeners.len())
            .finish_non_exhaustive()
    }
}
