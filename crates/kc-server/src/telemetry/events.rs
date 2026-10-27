//! Event counters fed by the event publisher.

use async_trait::async_trait;
use kc_core::EventListener;
use kc_model::{AdminEvent, LoginEvent};

use super::{RealmLabels, admin_event, login_event};
use crate::config::TelemetryConfig;

/// Counts every login and admin event a realm publishes, whatever listeners it names.
#[derive(Debug, Clone)]
pub(crate) struct EventCounter {
    config: TelemetryConfig,
}

impl EventCounter {
    pub(crate) fn new(config: TelemetryConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl EventListener for EventCounter {
    async fn on_login_event(&self, event: &LoginEvent) {
        let realm = RealmLabels::of(&self.config, event.tenant_id, event.realm_id);
        login_event(event.kind, event.error.as_deref(), realm);
    }

    async fn on_admin_event(&self, event: &AdminEvent) {
        let realm = RealmLabels::of(&self.config, event.tenant_id, event.realm_id);
        admin_event(event, realm);
    }
}
