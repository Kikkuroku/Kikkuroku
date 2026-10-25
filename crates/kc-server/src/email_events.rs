use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_authn::vocabulary::event_detail;
use kc_core::EventListener;
use kc_email::{EmailRenderer, EventNotice, Notice};
use kc_model::{AdminEvent, Email, EventKind, Locale, LoginEvent, Realm, User};
use kc_storage::{StorageResult, TenantTransaction};

use crate::jobs::OutboxWaker;
use crate::routes::mail::{self, Letter};

/// The listener realms name to have their users told by e-mail of failed logins, credential
/// changes and lockouts.
pub const EMAIL_LISTENER: &str = "email";

/// How event times read in e-mails.
const TIME_FORMAT: &str = "%Y-%m-%d %H:%M UTC";

/// Tells users of failed logins, credential changes and lockouts on their account: queues an
/// e-mail to their verified address in the transaction that records the event.
pub(crate) struct EmailEventListener {
    emails: Arc<dyn EmailRenderer>,
    outbox: OutboxWaker,
}

impl EmailEventListener {
    pub(crate) fn new(emails: Arc<dyn EmailRenderer>, outbox: OutboxWaker) -> Self {
        Self { emails, outbox }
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
