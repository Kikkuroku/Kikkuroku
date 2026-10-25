use async_trait::async_trait;
use kc_model::vocabulary::attribute;
use kc_model::{AuthenticationSession, Locale, Realm, User};

use super::{ActionContext, ActionOutcome, RequiredActionProvider};
use crate::error::AuthResult;
use crate::form::Form;
use crate::vocabulary::note;

/// Keeps the locale the user picked on the login's pages (`kc_locale`) in their profile, so
/// that later pages and e-mails use it; it shows no page.
#[derive(Debug, Clone, Copy, Default)]
pub struct UpdateLocale;

#[async_trait]
impl RequiredActionProvider for UpdateLocale {
    fn triggered(&self, _: &Realm, session: &AuthenticationSession, user: &User) -> bool {
        picked(session)
            .is_some_and(|picked| user.attribute(attribute::LOCALE) != Some(picked.as_str()))
    }

    async fn challenge(&self, ctx: &ActionContext<'_>) -> AuthResult<ActionOutcome> {
        if let Some(picked) = picked(ctx.session) {
            ctx.flow
                .tx
                .users()
                .update(User {
                    attributes: ctx
                        .user
                        .attributes
                        .clone()
                        .into_iter()
                        .chain([(attribute::LOCALE.to_owned(), vec![picked.to_string()])])
                        .collect(),
                    ..ctx.user.clone()
                })
                .await?;
        }
        Ok(ActionOutcome::Completed)
    }

    async fn process(&self, ctx: &ActionContext<'_>, _: &Form) -> AuthResult<ActionOutcome> {
        self.challenge(ctx).await
    }
}

/// The locale the user picked during the login.
fn picked(session: &AuthenticationSession) -> Option<Locale> {
    session
        .notes
        .get(note::LOCALE)
        .and_then(|tag| Locale::parse(tag).ok())
}
