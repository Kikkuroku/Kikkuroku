use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{OutgoingEmailId, RealmId, TenantId};
use crate::names::Email;
use crate::secret::Secret;

/// An e-mail waiting in the outbox: rendered when it was asked for, in the transaction of the
/// work that asked, and sent by a job through the realm's mail settings as they are then. Its
/// subject and bodies are secrets: they carry action links and codes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutgoingEmail {
    pub id: OutgoingEmailId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub to: Email,
    pub subject: Secret,
    pub text: Secret,
    pub html: Secret,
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

impl OutgoingEmail {
    #[must_use]
    pub fn new(
        id: OutgoingEmailId,
        realm: RealmContext,
        to: Email,
        subject: impl Into<String>,
        text: impl Into<String>,
        html: impl Into<String>,
        created_at: Timestamp,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            to,
            subject: Secret::new(subject),
            text: Secret::new(text),
            html: Secret::new(html),
            attempts: 0,
            next_attempt_at: created_at,
            last_error: None,
            created_at,
            version: 0,
        }
    }

    /// The e-mail with one more attempt started; unless that attempt settles it, the next one
    /// may start at `retry_at`.
    #[must_use]
    pub fn attempting(self, retry_at: Timestamp) -> Self {
        Self {
            attempts: self.attempts.saturating_add(1),
            next_attempt_at: retry_at,
            ..self
        }
    }

    /// The e-mail after an attempt failed with `error`.
    #[must_use]
    pub fn failed(self, error: impl Into<String>) -> Self {
        Self {
            last_error: Some(error.into()),
            ..self
        }
    }
}

impl_realm_scoped!(OutgoingEmail => OutgoingEmail);
