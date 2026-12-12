use std::sync::Arc;
use std::time::Duration;

use kc_admin_api::representation::{ExtensionPoint, ProviderCatalog};
use kc_core::{EventListener, EventPublisher, LoggingListener, RecipientLimit};
use kc_model::ProviderId;

use crate::email_events::{EMAIL_LISTENER, EmailEventListener};
use crate::health::{ClockSkew, HealthMonitor, StorageClock};
use crate::telemetry::EventCounter;
use crate::webhook::WEBHOOK_SINK;

use super::oidc::OidcServices;
use super::{AppState, LOG_LISTENER, built_in_id};

impl AppState {
    /// The ids configuration may name at each extension point: the extensions' catalog, with
    /// the event listeners and sinks as the server runs them, built-in ones included.
    pub fn provider_catalog(&self) -> ProviderCatalog {
        self.extensions
            .catalog()
            .with(
                ExtensionPoint::EventListener,
                self.events.listener_ids().map(ProviderId::as_str),
            )
            .with(
                ExtensionPoint::EventSink,
                self.events.sink_ids().map(ProviderId::as_str),
            )
    }

    /// The state with its event listeners rebuilt and handed to the login service, and the
    /// providers realms install in its registries.
    pub(super) fn wired(self) -> Self {
        let email = EmailEventListener::new(
            Arc::clone(&self.oidc.emails),
            self.outbox.clone(),
            RecipientLimit::default(),
        );
        let counter = EventCounter::new(self.config.telemetry.clone());
        let built_in: [(&str, Arc<dyn EventListener>); 2] = [
            (EMAIL_LISTENER, Arc::new(email)),
            (LOG_LISTENER, Arc::new(LoggingListener)),
        ];
        let with_listeners = built_in.into_iter().fold(
            EventPublisher::default().with_listener_everywhere(Arc::new(counter)),
            |events, (id, listener)| events.with_listener(built_in_id(id), listener),
        );
        let events = self.realms.events(
            self.extensions.events(
                self.oidc
                    .webhook
                    .clone()
                    .into_iter()
                    .fold(with_listeners, |events, webhook| {
                        events.with_sink(built_in_id(WEBHOOK_SINK), webhook)
                    }),
            ),
        );
        let oidc = OidcServices {
            mappers: self.realms.protocol_mappers(self.oidc.mappers.clone()),
            login: self.realms.login(
                self.oidc
                    .login
                    .clone()
                    .with_events(events.clone())
                    .with_validators(self.validators()),
            ),
            ..OidcServices::clone(&self.oidc)
        };
        Self {
            oidc: Arc::new(oidc),
            events,
            ..self
        }
    }

    /// A monitor of the storage, the extensions' checks and, when the server runs any, its
    /// components, publishing to [`Self::health`]; add the cache, pool and jobs of the instance
    /// before spawning it.
    pub fn health_monitor(&self) -> HealthMonitor {
        let monitor = HealthMonitor::new(
            self.shared_store(),
            self.health.clone(),
            self.config.health.clone(),
        )
        .with_checks(self.extensions.health_checks().to_vec())
        .with_clock(ClockSkew::new(
            Arc::new(StorageClock(self.shared_store())),
            Duration::from_millis(self.config.health.max_clock_skew_millis.get()),
        ))
        .with_event_outbox(Duration::from_secs(
            self.config.jobs.events.interval_secs.get(),
        ));
        let components = &self.config.components;
        (components.directory.is_some()
            || !components.install.is_empty()
            || components.realms.enabled)
            .then(|| self.extensions.component_calls().clone())
            .into_iter()
            .fold(monitor, HealthMonitor::with_components)
    }
}
