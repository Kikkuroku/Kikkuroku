use std::collections::BTreeMap;

use futures::{StreamExt, TryStreamExt, stream};
use kc_email::{Content, Email, EmailError, HeaderText, Mailbox};
use kc_model::realm::SmtpSettings;
use kc_model::{OutgoingEmail, Realm, RealmId, Tenant, Timestamp};
use kc_storage::StorageResult;

use super::super::claims::{retry_at, taken};

use super::{OutboxJob, vocabulary};

/// An e-mail this instance took for an attempt, with its realm as it is now.
pub(super) struct Claim {
    pub(super) email: OutgoingEmail,
    pub(super) realm: Realm,
}

/// Why an attempt failed.
pub(super) enum Failure {
    /// The realm's mail settings were removed after the e-mail was queued.
    Unconfigured,
    Email(EmailError),
}

impl Failure {
    pub(super) fn transient(&self) -> bool {
        match self {
            Self::Unconfigured => false,
            Self::Email(err) => err.is_transient(),
        }
    }

    pub(super) fn reason(&self) -> String {
        match self {
            Self::Unconfigured => vocabulary::NO_SETTINGS.to_owned(),
            Self::Email(err) => err.to_string(),
        }
    }
}

/// `email` as `settings` send it now.
fn message(settings: &SmtpSettings, email: &OutgoingEmail) -> Email {
    Email::from_realm(
        settings,
        Mailbox::new(email.to.clone()),
        Content {
            subject: HeaderText::new(email.subject.expose()),
            text: email.text.expose().to_owned(),
            html: email.html.expose().to_owned(),
        },
    )
}

impl OutboxJob {
    /// Takes the tenant's due e-mails for an attempt each, committed before anything is sent;
    /// those another instance took first are left to it.
    pub(super) async fn claim(&self, tenant: &Tenant, now: Timestamp) -> StorageResult<Vec<Claim>> {
        let tx = self.store.begin(tenant.context()).await?;
        let due = tx
            .outgoing_emails()
            .due(now, self.config.batch.get())
            .await?;
        if due.is_empty() {
            tx.rollback().await?;
            return Ok(Vec::new());
        }
        let realms: BTreeMap<RealmId, Realm> = tx
            .realms()
            .list()
            .await?
            .into_iter()
            .map(|realm| (realm.id, realm))
            .collect();
        let outbox = tx.outgoing_emails();
        let claimed: Vec<OutgoingEmail> = stream::iter(due)
            .then(|email| {
                let retry = retry_at(&self.config, now, email.attempts);
                outbox.update(email.attempting(retry))
            })
            .filter_map(|claimed| async move { taken(claimed).transpose() })
            .try_collect()
            .await?;
        tx.commit().await?;
        Ok(claimed
            .into_iter()
            .filter_map(|email| {
                realms
                    .get(&email.realm_id)
                    .cloned()
                    .map(|realm| Claim { email, realm })
            })
            .collect())
    }

    /// Sends `claim`'s e-mail through its realm's mail settings.
    pub(super) async fn attempt(&self, claim: &Claim) -> Result<(), Failure> {
        let settings = claim.realm.email.as_ref().ok_or(Failure::Unconfigured)?;
        let sender = self.senders.sender(settings).map_err(Failure::Email)?;
        sender
            .send(&message(settings, &claim.email))
            .await
            .map_err(Failure::Email)
    }
}
