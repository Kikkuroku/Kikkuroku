use async_trait::async_trait;
use kc_core::{AttributeChanges, ProfileContext, ProfileTarget, UserProfile};
use kc_model::EventKind;

use super::{ActionContext, ActionEvent, ActionOutcome, RequiredActionProvider};
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{FormError, Page};
use crate::profile_form;
use crate::vocabulary::{EVENT_DETAIL_LIST_SEPARATOR, event_detail};

/// The user completes or corrects their profile, as the realm's user profile lets them in the
/// update profile context; a changed e-mail address is no longer verified.
#[derive(Debug, Clone, Copy, Default)]
pub struct UpdateProfile;

#[async_trait]
impl RequiredActionProvider for UpdateProfile {
    fn initiated_by_applications(&self) -> bool {
        true
    }

    async fn challenge(&self, ctx: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        let profile = user_profile(ctx);
        let target = ProfileTarget::Existing(ctx.user);
        let current = profile.current_values(target);
        Ok(page(&profile, target, &current, Vec::new()))
    }

    async fn process(&self, ctx: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome> {
        let profile = user_profile(ctx);
        let target = ProfileTarget::Existing(ctx.user);
        let submitted = profile_form::submitted(&profile, target, form);
        let update = match profile.validate(target, &submitted) {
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
        ctx.flow.tx.users().update(update.into_user()).await?;
        Ok(ActionOutcome::CompletedWith(
            ActionEvent::new(EventKind::UpdateProfile)
                .with_detail(event_detail::UPDATED_ATTRIBUTES, changed),
        ))
    }
}

fn user_profile<'a>(ctx: &ActionContext<'a>) -> UserProfile<'a> {
    UserProfile::for_realm(ctx.flow.realm, ProfileContext::UpdateProfile)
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
