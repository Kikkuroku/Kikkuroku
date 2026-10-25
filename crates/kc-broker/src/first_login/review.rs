use async_trait::async_trait;
use kc_authn::{
    AuthResult, Authenticator, ConfigEntries, ConfigError, Form, FormError, FormField, Outcome,
    Page, StepConfig, StepContext,
};
use kc_core::user_profile::{Access, NewUser};
use kc_core::{AttributeChanges, ProfileContext, ProfileTarget, UserProfile};
use kc_model::vocabulary::attribute;
use kc_model::vocabulary::authenticator::{config, update_profile};
use kc_model::{StringMap, UserId};

use super::{FirstLogin, Review, noted, outside, running};
use crate::profile::username;
use crate::vocabulary::BROKERED_USER;

/// Shows the profile the identity brings for a new account, as the realm's user profile lets
/// users fill it in on a first broker login, and keeps what the user submits once it is valid.
/// The step's `update_profile` decides when the page shows; it always does when the user asked
/// to review the profile again.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReviewProfile;

/// When the profile is shown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
enum UpdateProfile {
    Always,
    /// When the user profile finds something missing or invalid.
    #[default]
    Missing,
    Never,
}

impl StepConfig for UpdateProfile {
    fn parse(config: Option<&StringMap>) -> Result<Self, ConfigError> {
        ConfigEntries::of(config)
            .parsed(config::UPDATE_PROFILE, |value| match value {
                update_profile::ALWAYS => Ok(Self::Always),
                update_profile::MISSING => Ok(Self::Missing),
                update_profile::NEVER => Ok(Self::Never),
                _ => Err(()),
            })
            .map(Option::unwrap_or_default)
    }
}

#[async_trait]
impl Authenticator for ReviewProfile {
    fn requires_user(&self) -> bool {
        false
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome> {
        let Some(first) = running(ctx) else {
            return Ok(outside());
        };
        let profile = user_profile(ctx);
        let target = new_user(ctx);
        let current = current(&profile, target, &first);
        let shown = match (first.review, UpdateProfile::parse(ctx.config)?) {
            (Review::Requested, _) | (_, UpdateProfile::Always) => true,
            (_, UpdateProfile::Never) => false,
            (_, UpdateProfile::Missing) => profile.validate(target, &current).is_err(),
        };
        Ok(if shown {
            Outcome::page(page(&profile, target, &current, Vec::new()))
        } else {
            Outcome::Success(None)
        })
    }

    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome> {
        let Some(first) = running(ctx) else {
            return Ok(outside());
        };
        let profile = user_profile(ctx);
        let target = new_user(ctx);
        let submitted = submitted(&profile, target, form);
        Ok(match profile.validate(target, &submitted) {
            Ok(_) => Outcome::Recorded {
                notes: noted(&reviewed(&profile, target, first, &submitted))?,
            },
            Err(errors) => Outcome::page(page(
                &profile,
                target,
                &submitted,
                errors.into_iter().map(FormError::Attribute).collect(),
            )),
        })
    }
}

fn user_profile<'a>(ctx: &StepContext<'a>) -> UserProfile<'a> {
    UserProfile::for_realm(ctx.realm, ProfileContext::IdentityProviderFirstLogin)
}

/// The account the profile is for; its id follows from the authentication session.
fn new_user<'a>(ctx: &StepContext<'_>) -> ProfileTarget<'a> {
    ProfileTarget::New(NewUser {
        id: UserId::derived(ctx.session.id, BROKERED_USER),
        realm: ctx.realm.context(),
        created_at: ctx.request.now,
    })
}

/// The values of the attributes the user may fill in, as the identity brought them; the
/// username is the one a new account would get.
fn current(
    profile: &UserProfile<'_>,
    target: ProfileTarget<'_>,
    first: &FirstLogin,
) -> AttributeChanges {
    profile
        .attributes(target)
        .into_iter()
        .filter(|found| found.access.is_editable())
        .map(|found| {
            let values = match found.name() {
                attribute::USERNAME => username(&first.profile, &first.identity)
                    .map(String::from)
                    .into_iter()
                    .collect(),
                name => first.profile.values(name),
            };
            (found.name().to_owned(), values)
        })
        .collect()
}

/// The values the user submitted for the attributes they may fill in.
fn submitted(
    profile: &UserProfile<'_>,
    target: ProfileTarget<'_>,
    form: &Form,
) -> AttributeChanges {
    profile
        .attributes(target)
        .into_iter()
        .filter(|found| found.access.is_editable())
        .filter_map(|found| {
            form.get(found.name())
                .map(|value| (found.name().to_owned(), vec![value.to_owned()]))
        })
        .collect()
}

/// `first` with the reviewed values; a changed e-mail is no longer verified.
fn reviewed(
    profile: &UserProfile<'_>,
    target: ProfileTarget<'_>,
    first: FirstLogin,
    submitted: &AttributeChanges,
) -> FirstLogin {
    let reviewed = profile
        .attributes(target)
        .into_iter()
        .filter(|found| found.access.is_editable())
        .fold(first.profile, |mapped, found| {
            let values = submitted.get(found.name()).unwrap_or_default().to_vec();
            mapped.with_attribute(&found.definition.name, values)
        });
    FirstLogin {
        profile: reviewed,
        review: Review::AsConfigured,
        ..first
    }
}

fn page(
    profile: &UserProfile<'_>,
    target: ProfileTarget<'_>,
    values: &AttributeChanges,
    errors: Vec<FormError>,
) -> Page {
    let attributes = profile
        .attributes(target)
        .into_iter()
        .filter(|found| found.access.is_editable())
        .map(|found| FormField {
            name: found.name().to_owned(),
            label: found.definition.display_name.clone(),
            required: found.access == Access::Required,
            value: values
                .get(found.name())
                .and_then(<[String]>::first)
                .cloned(),
        })
        .collect();
    Page::ReviewProfile { attributes, errors }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNKNOWN_MODE: &str = "sometimes";

    fn config(value: &str) -> StringMap {
        StringMap::from([(config::UPDATE_PROFILE.to_owned(), value.to_owned())])
    }

    #[test]
    fn the_profile_shows_when_something_is_missing_unless_configured_otherwise() {
        assert_eq!(UpdateProfile::parse(None), Ok(UpdateProfile::Missing));
        assert_eq!(
            UpdateProfile::parse(Some(&config(update_profile::ALWAYS))),
            Ok(UpdateProfile::Always)
        );
        assert_eq!(
            UpdateProfile::parse(Some(&config(update_profile::NEVER))),
            Ok(UpdateProfile::Never)
        );
        assert_eq!(
            UpdateProfile::parse(Some(&config(UNKNOWN_MODE))),
            Err(ConfigError::invalid(config::UPDATE_PROFILE))
        );
    }
}
