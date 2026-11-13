use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{
    AdminEvent, Event, LoginEvent, OutgoingEvent, OutgoingEventId, ProviderId, Realm, RealmContext,
};
use kc_storage::{StorageResult, TenantTransaction};
use tokio::sync::Notify;

use crate::event_sink::{EventSink, RealmSinks, SinkError};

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
            session = ?event.session_id,
            address = ?event.ip_address,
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
            actor = ?event.actor.user_id,
            actor_client = ?event.actor.client_id,
            address = ?event.actor.ip_address,
            error = ?event.error,
            "admin event"
        );
    }
}

/// Stores events as the realm configures, queues them for the realm's sinks and the sinks of
/// every realm, and hands them to the realm's listeners and the listeners of every realm.
#[derive(Clone, Default)]
pub struct EventPublisher {
    listeners: BTreeMap<ProviderId, Arc<dyn EventListener>>,
    everywhere: Vec<Arc<dyn EventListener>>,
    sinks: BTreeMap<ProviderId, Arc<dyn EventSink>>,
    sinks_everywhere: BTreeSet<ProviderId>,
    realms: Option<Arc<dyn RealmSinks>>,
    queued: Arc<Notify>,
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

    /// The ids of the listeners realms may name.
    pub fn listener_ids(&self) -> impl Iterator<Item = &ProviderId> {
        self.listeners.keys()
    }

    /// The ids of the sinks realms may name, and of those every realm's events reach.
    pub fn sink_ids(&self) -> impl Iterator<Item = &ProviderId> {
        self.sinks.keys()
    }

    /// A sink realms may name among their listeners.
    #[must_use]
    pub fn with_sink(self, id: ProviderId, sink: Arc<dyn EventSink>) -> Self {
        let sinks = self.sinks.into_iter().chain([(id, sink)]).collect();
        Self { sinks, ..self }
    }

    /// A sink of every realm's events, whatever the realm names.
    #[must_use]
    pub fn with_sink_everywhere(self, id: ProviderId, sink: Arc<dyn EventSink>) -> Self {
        let sinks_everywhere = self
            .sinks_everywhere
            .iter()
            .cloned()
            .chain([id.clone()])
            .collect();
        Self {
            sinks_everywhere,
            ..self.with_sink(id, sink)
        }
    }

    /// The sinks realms install, which they name among their listeners like the server's.
    #[must_use]
    pub fn with_realm_sinks(self, realms: Arc<dyn RealmSinks>) -> Self {
        Self {
            realms: Some(realms),
            ..self
        }
    }

    /// The server's sink of `id`, which events queued for `id` go to.
    pub fn sink(&self, id: &ProviderId) -> Option<Arc<dyn EventSink>> {
        self.sinks.get(id).cloned()
    }

    /// The sink events of `realm` queued for `id` go to: the server's, else the realm's own,
    /// found with `tx`.
    pub async fn sink_of(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        id: &ProviderId,
    ) -> Result<Option<Arc<dyn EventSink>>, SinkError> {
        match (self.sink(id), &self.realms) {
            (Some(sink), _) => Ok(Some(sink)),
            (None, Some(realms)) => realms.sink(tx, realm, id).await,
            (None, None) => Ok(None),
        }
    }

    /// Whether events of realms naming `id` go to a sink only realms install.
    fn may_be_realm_sink(&self, id: &ProviderId) -> bool {
        self.realms.is_some() && !self.sinks.contains_key(id) && !self.listeners.contains_key(id)
    }

    /// Completes once a dispatch of queued events was sent since the last completion.
    pub async fn queued(&self) {
        self.queued.notified().await;
    }

    /// Stores `event` within `tx` when the realm stores login events, queues it for the
    /// realm's sinks and lets the realm's listeners act within `tx`. Send the returned dispatch
    /// after `tx` committed.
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
        self.dispatch(tx, realm, listeners, Event::Login(event))
            .await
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
        self.dispatch(tx, realm, self.listeners_of(realm), Event::Admin(event))
            .await
    }

    /// Queues `event` within `tx` for the realm's sinks.
    async fn dispatch(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        listeners: Vec<Arc<dyn EventListener>>,
        event: Event,
    ) -> StorageResult<Dispatch> {
        let sinks = self.sinks_of(tx, realm).await?;
        let queued: Vec<OutgoingEvent> = sinks
            .into_iter()
            .map(|sink| {
                OutgoingEvent::new(
                    OutgoingEventId::generate(),
                    sink,
                    event.clone(),
                    event.time(),
                )
            })
            .collect();
        stream::iter(queued.iter().cloned())
            .map(Ok)
            .try_for_each(
                |queued| async move { tx.outgoing_events().enqueue(queued).await.map(drop) },
            )
            .await?;
        Ok(Dispatch {
            listeners,
            event,
            queued: (!queued.is_empty()).then(|| Arc::clone(&self.queued)),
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

    /// The server's sinks of every realm and those `realm` names: the server's, then the
    /// enabled installations of the realm.
    async fn sinks_of(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
    ) -> StorageResult<BTreeSet<ProviderId>> {
        let named = &realm.events.listeners;
        let installed: Vec<ProviderId> = match &self.realms {
            Some(realms) => {
                stream::iter(named.iter().filter(|id| self.may_be_realm_sink(id)))
                    .map(Ok)
                    .try_filter_map(|id| async move {
                        Ok(realms
                            .installed(tx, realm.context(), id)
                            .await?
                            .then(|| id.clone()))
                    })
                    .try_collect()
                    .await?
            }
            None => Vec::new(),
        };
        Ok(self
            .sinks_everywhere
            .iter()
            .chain(named.iter().filter(|id| self.sinks.contains_key(*id)))
            .cloned()
            .chain(installed)
            .collect())
    }
}

impl fmt::Debug for EventPublisher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventPublisher")
            .field("listeners", &self.listeners.keys().collect::<Vec<_>>())
            .field("everywhere", &self.everywhere.len())
            .field("sinks", &self.sinks.keys().collect::<Vec<_>>())
            .field("sinks_everywhere", &self.sinks_everywhere)
            .field("realms", &self.realms.is_some())
            .finish_non_exhaustive()
    }
}

/// An event waiting to be delivered to listeners, and to wake the delivery of what it queued.
#[must_use = "events reach listeners only when sent"]
pub struct Dispatch {
    listeners: Vec<Arc<dyn EventListener>>,
    event: Event,
    queued: Option<Arc<Notify>>,
}

impl Dispatch {
    pub async fn send(self) {
        for listener in &self.listeners {
            match &self.event {
                Event::Login(event) => listener.on_login_event(event).await,
                Event::Admin(event) => listener.on_admin_event(event).await,
            }
        }
        if let Some(queued) = self.queued {
            queued.notify_one();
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
