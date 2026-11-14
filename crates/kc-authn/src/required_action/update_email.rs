use std::collections::BTreeSet;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta};
use kc_core::user_profile::ValidatorRegistry;
use kc_core::{AttributeChanges, ProfileContext, ProfileTarget, UserProfile};
use kc_model::vocabulary::attribute;
use kc_model::{Email, EventKind, Realm, SecretMap, StringMap, Timestamp, User};
use kc_storage::TenantTransaction;

use super::verify_email::RESEND_COOLDOWN;
use super::{ActionContext, ActionEvent, ActionOutcome, RequiredActionProvider};
use crate::error::AuthResult;
use crate::form::Form;
use crate::notification::Notification;
use crate::outcome::{FormError, Message, Page};
use crate::profile_form;
use crate::vocabulary::{event_detail, note};

/// The user changes their e-mail address. When the realm verifies addresses, the address
/// changes once the link sent to the new one was opened, and is verified then; otherwise it
/// changes at once and is no longer verified. The new address passes the realm's user profile
/// in the update e-mail context and must not be another user's.
#[derive(Debug, Clone, Copy, Default)]
pub struct UpdateEmail;

#[async_trait]
impl RequiredActionProvider for UpdateEmail {
    fn initiated_by_applications(&self) -> bool {
        true
    }

    async fn challenge(&self, ctx: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        Ok(match pending(ctx) {
            Some(address) if confirmed(ctx.user, &address) => ActionOutcome::Completed,
            Some(address) => waiting(ctx, &address, None),
            None => ActionOutcome::page(page(ctx, current(ctx.user), None, None, Vec::new())),
        })
    }

    async fn process(&self, ctx: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome> {
        if pending(ctx).is_some_and(|address| confirmed(ctx.user, &address)) {
            return Ok(ActionOutcome::Completed);
        }
        let submitted = form.get(attribute::EMAIL).unwrap_or_default();
        let locked = ctx.locked().await?.attributes;
        let user = match changed_email(
            ctx.flow.tx,
            ctx.flow.realm,
            (ctx.flow.validators, &locked),
            ctx.user,
            submitted,
        )
        .await?
        {
            Ok(user) => user,
            Err(errors) => {
                return Ok(ActionOutcome::page(page(
                    ctx,
                    Some(submitted.to_owned()),
                    None,
                    None,
                    errors,
                )));
            }
        };
        let Some(address) = user.email.as_ref().map(|email| email.address.clone()) else {
            return Ok(ActionOutcome::Completed);
        };
        let unchanged = ctx
            .user
            .email
            .as_ref()
            .is_some_and(|email| email.address == address && email.verified);
        if unchanged {
            return Ok(ActionOutcome::Completed);
        }
        if !ctx.flow.realm.login.verify_email {
            let previous = current(ctx.user).unwrap_or_default();
            ctx.flow
                .federation
                .write_profile(ctx.flow.tx, ctx.flow.realm, &user)
                .await?;
            ctx.flow.tx.users().update(user).await?;
            return Ok(ActionOutcome::CompletedWith(
                ActionEvent::new(EventKind::UpdateEmail)
                    .with_detail(event_detail::PREVIOUS_EMAIL, previous)
                    .with_detail(event_detail::UPDATED_EMAIL, address.as_str()),
            ));
        }
        let now = ctx.flow.request.now;
        let too_soon = pending(ctx).as_ref() == Some(&address)
            && sent_at(ctx).is_some_and(|sent| !cooled_down(sent, now));
        Ok(if too_soon {
            waiting(ctx, &address, Some(Message::ResendTooSoon))
        } else {
            send(ctx, address, now)
        })
    }
}

/// `user` with `address` as their e-mail address, as the realm's user profile accepts it in the
/// update e-mail context with `validators` and the `locked` attributes read-only, or what is
/// wrong with it.
pub async fn changed_email(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    (validators, locked): (&ValidatorRegistry, &BTreeSet<String>),
    user: &User,
    address: &str,
) -> AuthResult<Result<User, Vec<FormError>>> {
    let profile = UserProfile::for_realm(realm, ProfileContext::UpdateEmail)
        .with_validators(validators)
        .with_locked(locked);
    let changes = AttributeChanges::new().with(attribute::EMAIL, [address]);
    let update = match profile
        .validate_checked(tx, ProfileTarget::Existing(user), &changes)
        .await
    {
        Ok(update) => update,
        Err(errors) => return Ok(Err(errors.into_iter().map(FormError::Attribute).collect())),
    };
    let rejected = profile_form::rejected(tx, realm, update.user()).await?;
    Ok(if rejected.is_empty() {
        Ok(update.into_user())
    } else {
        Err(rejected)
    })
}

/// The new address a link was sent to in this login.
fn pending(ctx: &ActionContext<'_>) -> Option<Email> {
    ctx.session
        .notes
        .get(note::UPDATE_EMAIL_PENDING)
        .and_then(|address| Email::parse(address).ok())
}

/// The link sent to `address` was opened: it is the user's verified address now.
fn confirmed(user: &User, address: &Email) -> bool {
    user.email
        .as_ref()
        .is_some_and(|email| &email.address == address && email.verified)
}

fn current(user: &User) -> Option<String> {
    user.email.as_ref().map(|email| email.address.to_string())
}

/// When this login last sent a link to a new address.
fn sent_at(ctx: &ActionContext<'_>) -> Option<Timestamp> {
    ctx.session
        .notes
        .get(note::UPDATE_EMAIL_SENT_AT)
        .and_then(|sent| sent.parse().ok())
        .and_then(|sent| DateTime::from_timestamp(sent, 0))
}

fn cooled_down(sent: Timestamp, now: Timestamp) -> bool {
    TimeDelta::from_std(RESEND_COOLDOWN)
        .is_ok_and(|cooldown| now.signed_duration_since(sent) >= cooldown)
}

/// The form for a new address, pre-filled with `address`.
fn page(
    ctx: &ActionContext<'_>,
    address: Option<String>,
    pending: Option<Email>,
    message: Option<Message>,
    errors: Vec<FormError>,
) -> Page {
    let profile = UserProfile::for_realm(ctx.flow.realm, ProfileContext::UpdateEmail)
        .with_validators(ctx.flow.validators);
    let values = AttributeChanges::new().with(attribute::EMAIL, address);
    Page::UpdateEmail {
        attributes: profile_form::fields(&profile, ProfileTarget::Existing(ctx.user), &values),
        pending,
        message,
        errors,
    }
}

/// The page waiting for the link sent to `address` to be opened.
fn waiting(ctx: &ActionContext<'_>, address: &Email, message: Option<Message>) -> ActionOutcome {
    ActionOutcome::page(page(
        ctx,
        Some(address.to_string()),
        Some(address.clone()),
        message,
        Vec::new(),
    ))
}

/// Sends a link to `address` that changes the user's address to it once opened.
fn send(ctx: &ActionContext<'_>, address: Email, now: Timestamp) -> ActionOutcome {
    ActionOutcome::Challenge {
        page: page(
            ctx,
            Some(address.to_string()),
            Some(address.clone()),
            Some(Message::EmailSent),
            Vec::new(),
        ),
        notes: StringMap::from([
            (note::UPDATE_EMAIL_PENDING.to_owned(), address.to_string()),
            (
                note::UPDATE_EMAIL_SENT_AT.to_owned(),
                now.timestamp().to_string(),
            ),
        ]),
        secret_notes: SecretMap::new(),
        notifications: vec![Notification::UpdateEmail {
            user: ctx.user.id,
            previous: ctx.user.email.as_ref().map(|email| email.address.clone()),
            address,
        }],
        events: Vec::new(),
    }
}
