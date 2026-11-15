use kc_core::Dispatch;
use kc_model::{
    EventId, EventKind, LoginEvent, OutgoingEmail, Realm, RealmScoped, Tenant, Timestamp,
};
use kc_storage::{StorageResult, TenantTransaction};

use super::super::claims::taken;
use crate::telemetry::OutboxOutcome;

use super::delivery::{Claim, Failure};
use super::{OutboxJob, vocabulary};

impl OutboxJob {
    /// Removes a sent e-mail, keeps a failed one for its retry or gives it up, in a
    /// transaction of its own.
    pub(super) async fn settle(
        &self,
        tenant: &Tenant,
        claim: Claim,
        outcome: Result<(), Failure>,
        now: Timestamp,
    ) -> StorageResult<OutboxOutcome> {
        let tx = self.store.begin(tenant.context()).await?;
        let Claim { email, realm } = claim;
        let (settled, dispatch) = match outcome {
            Ok(()) => {
                tx.outgoing_emails()
                    .delete(email.realm_context(), email.id)
                    .await?;
                (OutboxOutcome::Sent, None)
            }
            Err(failure) if failure.transient() && email.attempts < self.config.attempts.get() => {
                let kept = tx
                    .outgoing_emails()
                    .update(email.failed(failure.reason()))
                    .await;
                taken(kept)?;
                (OutboxOutcome::Retried, None)
            }
            Err(failure) => {
                let dispatch = self
                    .give_up(tx.as_ref(), &realm, email, &failure, now)
                    .await?;
                (OutboxOutcome::GivenUp, Some(dispatch))
            }
        };
        tx.commit().await?;
        if let Some(dispatch) = dispatch {
            dispatch.send().await;
        }
        Ok(settled)
    }

    /// Removes `email` and records that it never went out.
    async fn give_up(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        email: OutgoingEmail,
        failure: &Failure,
        now: Timestamp,
    ) -> StorageResult<Dispatch> {
        let reason = failure.reason();
        tracing::warn!(
            realm = %realm.name,
            attempts = email.attempts,
            error = %reason,
            "an e-mail was given up"
        );
        tx.outgoing_emails()
            .delete(email.realm_context(), email.id)
            .await?;
        let event = LoginEvent::new(
            EventId::generate(),
            realm.context(),
            EventKind::SendEmail,
            now,
        )
        .failed(vocabulary::SEND_FAILED)
        .with_detail(vocabulary::EMAIL, email.to.as_str())
        .with_detail(vocabulary::ATTEMPTS, email.attempts.to_string())
        .with_detail(vocabulary::REASON, reason);
        self.events.record_login(tx, realm, event).await
    }
}
