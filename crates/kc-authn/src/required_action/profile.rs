use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_core::{AttributeChanges, FieldError, ProfileContext, ProfileTarget, UserProfile};
use kc_model::{EventKind, SecretMap, StringMap, User};
use kc_storage::TenantTransaction;

use super::{ActionContext, ActionEvent, ActionOutcome, RequiredActionProvider};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{FormError, Page};
use crate::profile_form;
use crate::vocabulary::{EVENT_DETAIL_LIST_SEPARATOR, event_detail};

/// The user completes or corrects their profile, as the realm's user profile lets them in the
/// update profile context and the login's requested scopes select; a changed e-mail address is
/// no longer verified.
#[derive(Debug, Clone, Copy, Default)]
pub struct UpdateProfile;

/// [`UpdateProfile`] whenever the user's profile does not satisfy the realm's user profile for
/// the login's requested scopes; done at once when it does.
#[derive(Debug, Clone, Copy, Default)]
pub struct VerifyProfile;

#[async_trait]
impl RequiredActionProvider for UpdateProfile {
    fn initiated_by_applications(&self) -> bool {
        true
    }

    async fn challenge(&self, ctx: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        let locked = ctx.locked().await?.attributes;
        Ok(current_page(&user_profile(ctx, &locked), ctx.user))
    }

    async fn process(&self, ctx: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome> {
        update(ctx, form).await
    }
}

#[async_trait]
impl RequiredActionProvider for VerifyProfile {
    async fn triggered(&self, ctx: &ActionContext<'_>) -> AuthResult<bool> {
        let locked = ctx.locked().await?.attributes;
        Ok(!is_satisfied(ctx.flow.tx, &user_profile(ctx, &locked), ctx.user).await)
    }

    async fn challenge(&self, ctx: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        let locked = ctx.locked().await?.attributes;
        let profile = user_profile(ctx, &locked);
        let target = ProfileTarget::Existing(ctx.user);
        let current = profile.current_values(target);
        Ok(
            match profile
                .validate_checked(ctx.flow.tx, target, &current)
                .await
            {
                Ok(_) => ActionOutcome::Completed,
                Err(errors) => {
                    let fields = to_update(&errors).join(EVENT_DETAIL_LIST_SEPARATOR);
                    let errors = errors.into_iter().map(FormError::Attribute).collect();
                    ActionOutcome::Challenge {
                        page: Page::UpdateProfile {
                            attributes: profile_form::fields(&profile, target, &current),
                            errors,
                        },
                        notes: StringMap::new(),
                        secret_notes: SecretMap::new(),
                        notifications: Vec::new(),
                        events: vec![
                            ActionEvent::new(EventKind::VerifyProfile)
                                .with_detail(event_detail::FIELDS_TO_UPDATE, fields),
                        ],
                    }
                }
            },
        )
    }

    async fn process(&self, ctx: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome> {
        update(ctx, form).await
    }
}

/// Validates the submitted profile and stores it.
async fn update(ctx: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome> {
    let locked = ctx.locked().await?.attributes;
    let profile = user_profile(ctx, &locked);
    let target = ProfileTarget::Existing(ctx.user);
    let submitted = profile_form::submitted(&profile, target, form);
    let update = match profile
        .validate_checked(ctx.flow.tx, target, &submitted)
        .await
    {
        Ok(update) => update,
        Err(errors) => {
            let errors = errors.into_iter().map(FormError::Attribute).collect();
            return Ok(page(&profile, target, &submitted, errors));
        }
    };
    let rejected = profile_form::rejected(ctx.flow.tx, ctx.flow.realm, update.user()).await?;
    if !rejected.is_empty() {
        return Ok(page(&profile, target, &submitted, rejected));
    }
    let changed = update
        .changed()
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(EVENT_DETAIL_LIST_SEPARATOR);
    ctx.flow
        .federation
        .write_profile(ctx.flow.tx, ctx.flow.realm, update.user())
        .await?;
    ctx.flow.tx.users().update(update.into_user()).await?;
    Ok(ActionOutcome::CompletedWith(
        ActionEvent::new(EventKind::UpdateProfile)
            .with_detail(event_detail::UPDATED_ATTRIBUTES, changed),
    ))
}

/// The profile in the update profile context, `locked` read-only.
fn user_profile<'a>(ctx: &'a ActionContext<'_>, locked: &'a BTreeSet<String>) -> UserProfile<'a> {
    UserProfile::for_realm(ctx.flow.realm, ProfileContext::UpdateProfile)
        .with_requested_scopes(ctx.flow.scopes)
        .with_validators(ctx.flow.validators)
        .with_locked(locked)
}

/// The attributes `errors` are about, each once, in the order of the errors.
fn to_update(errors: &[FieldError]) -> Vec<&str> {
    errors
        .iter()
        .map(FieldError::attribute)
        .fold(Vec::new(), |fields, field| {
            if fields.contains(&field) {
                fields
            } else {
                fields.into_iter().chain([field]).collect()
            }
        })
}

/// Whether the user's current values pass the profile's requirements and validations.
async fn is_satisfied(tx: &dyn TenantTransaction, profile: &UserProfile<'_>, user: &User) -> bool {
    let target = ProfileTarget::Existing(user);
    profile
        .validate_checked(tx, target, &profile.current_values(target))
        .await
        .is_ok()
}

fn current_page(profile: &UserProfile<'_>, user: &User) -> ActionOutcome {
    let target = ProfileTarget::Existing(user);
    page(profile, target, &profile.current_values(target), Vec::new())
}

fn page(
    profile: &UserProfile<'_>,
    target: ProfileTarget<'_>,
    values: &AttributeChanges,
    errors: Vec<FormError>,
) -> ActionOutcome {
    ActionOutcome::page(Page::UpdateProfile {
        attributes: profile_form::fields(profile, target, values),
        errors,
    })
}
