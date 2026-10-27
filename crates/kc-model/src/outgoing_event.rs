use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::context::impl_realm_scoped;
use crate::event::Event;
use crate::ids::{OutgoingEventId, RealmId, TenantId};
use crate::names::ProviderId;

/// An event queued for one sink in the transaction that recorded it, and delivered by a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutgoingEvent {
    pub id: OutgoingEventId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub sink: ProviderId,
    pub event: Event,
    /// Attempts started so far.
    pub attempts: u32,
    /// When the next attempt may start.
    pub next_attempt_at: Timestamp,
    /// What the last failed attempt reported.
    pub last_error: Option<String>,
    pub created_at: Timestamp,
    /// Incremented by storage on every update; updating a stale version fails.
    pub version: u64,
}

impl OutgoingEvent {
    /// `event` queued for `sink` in the event's realm, due at once.
    #[must_use]
    pub fn new(id: OutgoingEventId, sink: ProviderId, event: Event, created_at: Timestamp) -> Self {
        let realm = event.realm();
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            sink,
            event,
            attempts: 0,
            next_attempt_at: created_at,
            last_error: None,
            created_at,
            version: 0,
        }
    }

    /// The event with one more attempt started; unless that attempt settles it, the next one
    /// may start at `retry_at`.
    #[must_use]
    pub fn attempting(self, retry_at: Timestamp) -> Self {
        Self {
            attempts: self.attempts.saturating_add(1),
            next_attempt_at: retry_at,
            ..self
        }
    }

    /// The event after an attempt failed with `error`.
    #[must_use]
    pub fn failed(self, error: impl Into<String>) -> Self {
        Self {
            last_error: Some(error.into()),
            ..self
        }
    }
}

impl_realm_scoped!(OutgoingEvent => OutgoingEvent);
