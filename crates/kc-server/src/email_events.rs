use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::TimeDelta;
use kc_authn::vocabulary::event_detail;
use kc_core::recipient_limit::mail as counted;
use kc_core::{EventListener, RecipientLimit};
use kc_email::{EmailRenderer, EventNotice, Notice};
use kc_model::duration::minutes;
use kc_model::{
    AdminEvent, Email, EventKind, Locale, LoginEvent, Realm, SaturatingTime, SingleUseEntry, User,
    UserId,
};
use kc_storage::{StorageResult, TenantTransaction};

use crate::jobs::OutboxWaker;
use crate::routes::mail::{self, Letter};

/// The listener realms name to have their users told by e-mail of failed logins, credential
/// changes and lockouts.
pub const EMAIL_LISTENER: &str = "email";

/// A user is told of failed logins once in this long: anyone who knows a username can fail
/// logins, so the notices of the others in between would only flood the mailbox.
const LOGIN_ERROR_NOTICE_EVERY: Duration = minutes(15);

/// The single-use entry that stands for a notice lately sent: `<prefix>:<user>`.
mod vocabulary {
    pub(super) const LOGIN_ERROR_NOTICE: &str = "email-notice-login-error";
    pub(super) const SEPARATOR: &str = ":";
}

/// How event times read in e-mails.
const TIME_FORMAT: &str = "%Y-%m-%d %H:%M UTC";

/// Tells users of failed logins, credential changes and lockouts on their account: queues an
/// e-mail to their verified address in the transaction that records the event.
pub(crate) struct EmailEventListener {
    emails: Arc<dyn EmailRenderer>,
    outbox: OutboxWaker,
    /// How many notices one address gets from a realm in a period.
    limit: RecipientLimit,
}

impl EmailEventListener {
    pub(crate) fn new(
        emails: Arc<dyn EmailRenderer>,
        outbox: OutboxWaker,
        limit: RecipientLimit,
    ) -> Self {
        Self {
            emails,
            outbox,
            limit,
        }
    }
}

#[async_trait]
impl EventListener for EmailEventListener {
    async fn within(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
        event: &LoginEvent,
    ) -> StorageResult<()> {
        let (Some(notice), Some(user)) = (mailed(event), event.user_id) else {
            return Ok(());
        };
        let Some(user) = tx.users().get(realm.context(), user).await? else {
            return Ok(());
        };
        let Some(to) = verified_address(&user) else {
            return Ok(());
        };
        if !due(tx, realm, &notice, user.id, event).await?
            || !within_limit(tx, realm, self.limit, &to, event).await?
        {
            return Ok(());
        }
        let letter = EventLetter {
            to,
            locale: mail::chosen_locale(&user),
            notice,
            at: event.time.format(TIME_FORMAT).to_string(),
            from: event.ip_address.map(|address| address.to_string()),
        };
        let emails = mail::compose(
            self.emails.as_ref(),
            tx,
            realm,
            &[letter],
            &mail::realm_locale(realm),
        )
        .await?;
        mail::queue(tx, realm, emails, event.time).await
    }

    async fn on_login_event(&self, event: &LoginEvent) {
        if event.user_id.is_some() && mailed(event).is_some() {
            self.outbox.wake();
        }
    }

    async fn on_admin_event(&self, _: &AdminEvent) {}
}

impl fmt::Debug for EmailEventListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailEventListener").finish_non_exhaustive()
    }
}

/// Whether `notice` goes out: a failed login only when the user was told of none within
/// [`LOGIN_ERROR_NOTICE_EVERY`], on any instance; everything else always.
async fn due(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    notice: &EventNotice,
    user: UserId,
    event: &LoginEvent,
) -> StorageResult<bool> {
    if !matches!(notice, EventNotice::LoginError) {
        return Ok(true);
    }
    let every = TimeDelta::from_std(LOGIN_ERROR_NOTICE_EVERY).unwrap_or(TimeDelta::MAX);
    let key = [vocabulary::LOGIN_ERROR_NOTICE, &user.to_string()].join(vocabulary::SEPARATOR);
    tx.single_use()
        .put_if_absent(
            SingleUseEntry::new(realm.context(), key, event.time.saturating_add(every)),
            event.time,
        )
        .await
}

/// Counts one more notice to `to`; `false`, with a log line, once the address got as many as
/// the period allows, on any instance: the notice is dropped.
async fn within_limit(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    limit: RecipientLimit,
    to: &Email,
    event: &LoginEvent,
) -> StorageResult<bool> {
    let admitted = limit
        .admit(tx, realm.context(), counted::EVENT_NOTICE, to, event.time)
        .await?
        .is_ok();
    if !admitted {
        tracing::info!(
            realm = %realm.name,
            event = ?event.kind,
            "account event notice dropped: the address got as many as a period allows"
        );
    }
    Ok(admitted)
}

/// What the user is told of `event`, if it is one the listener mails: failed logins and
/// successful credential changes and lockouts.
fn mailed(event: &LoginEvent) -> Option<EventNotice> {
    let credential = || {
        event
            .details
            .get(event_detail::CREDENTIAL_TYPE)
            .cloned()
            .unwrap_or_default()
    };
    match (event.kind, event.error.is_some()) {
        (EventKind::Login, true) => Some(EventNotice::LoginError),
        (EventKind::UpdatePassword, false) => Some(EventNotice::UpdatePassword),
        (EventKind::UpdateTotp, false) => Some(EventNotice::UpdateTotp),
        (EventKind::RemoveTotp, false) => Some(EventNotice::RemoveTotp),
        (EventKind::UpdateCredential, false) => Some(EventNotice::UpdateCredential {
            credential: credential(),
        }),
        (EventKind::RemoveCredential, false) => Some(EventNotice::RemoveCredential {
            credential: credential(),
        }),
        (EventKind::UserDisabledByTemporaryLockout, false) => Some(EventNotice::TemporaryLockout),
        (EventKind::UserDisabledByPermanentLockout, false) => Some(EventNotice::PermanentLockout),
        _ => None,
    }
}

fn verified_address(user: &User) -> Option<Email> {
    user.email
        .as_ref()
        .filter(|email| email.verified)
        .map(|email| email.address.clone())
}

/// The e-mail telling a user of an event on their account.
struct EventLetter {
    to: Email,
    locale: Option<Locale>,
    notice: EventNotice,
    at: String,
    from: Option<String>,
}

impl Letter for EventLetter {
    fn to(&self) -> &Email {
        &self.to
    }

    fn locale(&self) -> Option<&Locale> {
        self.locale.as_ref()
    }

    fn notice(&self) -> Notice<'_> {
        Notice::Event {
            event: &self.notice,
            at: &self.at,
            from: self.from.as_deref(),
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_core::{default_keys, provision_tenant};
    use kc_model::duration::hours;
    use kc_model::{EventId, RealmId, Tenant, TenantId};
    use kc_storage::Store;
    use kc_storage_memory::MemoryStore;

    use super::*;

    const JANE: &str = "jane@corp.example";
    const LIMIT: RecipientLimit = RecipientLimit {
        max: 2,
        per: hours(1),
    };

    #[tokio::test]
    async fn notices_beyond_the_limit_of_an_address_are_dropped() {
        let store = MemoryStore::new();
        let now = Utc::now();
        let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
        let realm_id = RealmId::generate();
        let keys = default_keys(tenant.context().realm(realm_id), now)
            .await
            .unwrap();
        let (tenant, realm) =
            provision_tenant(&store, tenant, realm_id, "main".parse().unwrap(), keys)
                .await
                .unwrap();
        let tx = store.begin(tenant.context()).await.unwrap();
        let to: Email = JANE.parse().unwrap();
        let event = LoginEvent::new(
            EventId::generate(),
            realm.context(),
            EventKind::UpdatePassword,
            now,
        );
        let sent = async || {
            within_limit(tx.as_ref(), &realm, LIMIT, &to, &event)
                .await
                .unwrap()
        };
        assert!(sent().await);
        assert!(sent().await);
        assert!(!sent().await);
    }
}
