use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta};
use kc_model::duration::seconds;
use kc_model::{SecretMap, StringMap, Timestamp, User, UserEmail};

use super::{ActionContext, ActionOutcome, RequiredActionProvider};
use crate::error::AuthResult;
use crate::form::Form;
use crate::notification::Notification;
use crate::outcome::{Message, Page};
use crate::vocabulary::note;

/// Time that has to pass before the user can ask for another verification e-mail.
pub const RESEND_COOLDOWN: Duration = seconds(30);

/// Sends a link to the user's e-mail address and waits until it was opened. Due when the realm
/// verifies e-mail addresses and the user's is not verified; without an address it does not
/// apply. The first page sends the e-mail once per login; answering the page asks for another
/// one, at most one per [`RESEND_COOLDOWN`].
#[derive(Debug, Clone, Copy, Default)]
pub struct VerifyEmail;

#[async_trait]
impl RequiredActionProvider for VerifyEmail {
    fn initiated_by_applications(&self) -> bool {
        true
    }

    async fn triggered(&self, ctx: &ActionContext<'_>) -> AuthResult<bool> {
        Ok(ctx.flow.realm.login.verify_email
            && ctx.user.email.as_ref().is_some_and(|email| !email.verified))
    }

    async fn challenge(&self, ctx: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        Ok(match pending(ctx.user) {
            Pending::Verified => ActionOutcome::Completed,
            Pending::NoAddress => ActionOutcome::Skipped,
            Pending::Unverified(email) if sent_at(ctx).is_some() => {
                ActionOutcome::page(page(email, None))
            }
            Pending::Unverified(email) => send(ctx, email, None),
        })
    }

    async fn process(&self, ctx: &ActionContext<'_>, _: &Form) -> AuthResult<ActionOutcome> {
        let now = ctx.flow.request.now;
        let cooled_down = |sent: Timestamp| {
            TimeDelta::from_std(RESEND_COOLDOWN)
                .is_ok_and(|cooldown| now.signed_duration_since(sent) >= cooldown)
        };
        Ok(match pending(ctx.user) {
            Pending::Verified => ActionOutcome::Completed,
            Pending::NoAddress => ActionOutcome::Skipped,
            Pending::Unverified(email) if sent_at(ctx).is_none_or(cooled_down) => {
                send(ctx, email, Some(Message::EmailSent))
            }
            Pending::Unverified(email) => {
                ActionOutcome::page(page(email, Some(Message::ResendTooSoon)))
            }
        })
    }
}

enum Pending<'a> {
    Verified,
    NoAddress,
    Unverified(&'a UserEmail),
}

fn pending(user: &User) -> Pending<'_> {
    match &user.email {
        None => Pending::NoAddress,
        Some(email) if email.verified => Pending::Verified,
        Some(email) => Pending::Unverified(email),
    }
}

/// When this login last sent a verification e-mail.
fn sent_at(ctx: &ActionContext<'_>) -> Option<Timestamp> {
    ctx.session
        .notes
        .get(note::VERIFY_EMAIL_SENT_AT)
        .and_then(|sent| sent.parse().ok())
        .and_then(|sent| DateTime::from_timestamp(sent, 0))
}

fn page(email: &UserEmail, message: Option<Message>) -> Page {
    Page::VerifyEmail {
        address: email.address.clone(),
        message,
    }
}

fn send(ctx: &ActionContext<'_>, email: &UserEmail, message: Option<Message>) -> ActionOutcome {
    ActionOutcome::Challenge {
        page: page(email, message),
        notes: StringMap::from([(
            note::VERIFY_EMAIL_SENT_AT.to_owned(),
            ctx.flow.request.now.timestamp().to_string(),
        )]),
        secret_notes: SecretMap::new(),
        notifications: vec![Notification::VerifyEmail {
            user: ctx.user.id,
            address: email.address.clone(),
        }],
        events: Vec::new(),
    }
}
