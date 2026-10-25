use std::collections::BTreeMap;

use async_trait::async_trait;
use kc_model::{EntityKind, OutgoingEmail, OutgoingEmailId, RealmContext, RealmId, Timestamp};
use kc_storage::{OutgoingEmailRepository, StorageError, StorageResult};

use crate::state::{TenantState, ensure, existing, in_realm, inserted};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn enqueued_email(&self, email: OutgoingEmail) -> StorageResult<(Self, OutgoingEmail)> {
        self.require_realm(EntityKind::OutgoingEmail, email.realm_id)?;
        let outgoing_emails = inserted(&self.outgoing_emails, email.id, email.clone())?;
        Ok((
            Self {
                outgoing_emails,
                ..self.clone()
            },
            email,
        ))
    }

    fn updated_email(&self, email: OutgoingEmail) -> StorageResult<(Self, OutgoingEmail)> {
        let stored = existing(&self.outgoing_emails, email.realm_id, &email.id)?;
        ensure(stored.version == email.version, || {
            StorageError::stale_version(EntityKind::OutgoingEmail, email.id)
        })?;
        let updated = OutgoingEmail {
            attempts: email.attempts,
            next_attempt_at: email.next_attempt_at,
            last_error: email.last_error,
            version: stored.version + 1,
            ..stored.clone()
        };
        Ok((
            Self {
                outgoing_emails: self.outgoing_emails.update(updated.id, updated.clone()),
                ..self.clone()
            },
            updated,
        ))
    }

    fn without_email(&self, realm: RealmId, id: OutgoingEmailId) -> Option<Self> {
        in_realm(&self.outgoing_emails, realm, &id).map(|_| Self {
            outgoing_emails: self.outgoing_emails.without(&id),
            ..self.clone()
        })
    }
}

#[async_trait]
impl OutgoingEmailRepository for MemoryTenantTransaction {
    async fn enqueue(&self, email: OutgoingEmail) -> StorageResult<OutgoingEmail> {
        let email = self.owned(email)?;
        self.write(|state| state.enqueued_email(email.clone()))
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: OutgoingEmailId,
    ) -> StorageResult<Option<OutgoingEmail>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.outgoing_emails, realm, &id).cloned()))
    }

    async fn due(&self, now: Timestamp, limit: usize) -> StorageResult<Vec<OutgoingEmail>> {
        Ok(self.read(|state| {
            let due: BTreeMap<_, _> = state
                .outgoing_emails
                .values()
                .filter(|email| email.next_attempt_at <= now)
                .map(|email| ((email.next_attempt_at, email.id), email.clone()))
                .collect();
            due.into_values().take(limit).collect()
        }))
    }

    async fn update(&self, email: OutgoingEmail) -> StorageResult<OutgoingEmail> {
        let email = self.owned(email)?;
        self.write(|state| state.updated_email(email.clone()))
    }

    async fn delete(&self, realm: RealmContext, id: OutgoingEmailId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_email(realm, id))
    }
}
