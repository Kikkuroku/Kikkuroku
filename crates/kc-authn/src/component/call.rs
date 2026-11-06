use kc_model::vocabulary::attribute;
use kc_model::{AuthenticationSession, Locale, Realm, StringMap, User};

use super::StepCall;
use super::state::{self, StateKey};
use crate::provider::StepContext;

/// The step's settings, the locales its pages should be in, and what it kept.
pub(super) fn inputs(ctx: &StepContext<'_>) -> (StringMap, Vec<Locale>, StringMap) {
    let settings = ctx.config.cloned().unwrap_or_default();
    let kept = state::kept(&ctx.session.notes, &StateKey::step(ctx.step.id));
    (settings, locales(ctx.user, ctx.session, ctx.realm), kept)
}

/// The locales a component's pages should be in.
pub(super) fn locales(
    user: Option<&User>,
    session: &AuthenticationSession,
    realm: &Realm,
) -> Vec<Locale> {
    let own = user
        .and_then(|user| user.attributes.get(attribute::LOCALE))
        .and_then(|values| values.first())
        .and_then(|locale| Locale::parse(locale).ok());
    let default = realm
        .localization
        .as_ref()
        .map(|localization| &localization.default_locale);
    preferred(own, &session.request.ui_locales, default)
}

pub(super) fn call<'a>(
    ctx: &'a StepContext<'_>,
    settings: &'a StringMap,
    locales: &'a [Locale],
    kept: &'a StringMap,
) -> StepCall<'a> {
    StepCall {
        realm: ctx.realm.context(),
        settings,
        client: &ctx.client.client_id,
        user: ctx.user,
        locales,
        state: kept,
    }
}

/// The user's own locale, those the client asked for (`ui_locales`), then the realm's default,
/// each once.
fn preferred(own: Option<Locale>, asked: &[Locale], default: Option<&Locale>) -> Vec<Locale> {
    own.into_iter()
        .chain(asked.iter().cloned())
        .chain(default.cloned())
        .fold(Vec::new(), |found, locale| {
            if found.contains(&locale) {
                found
            } else {
                found.into_iter().chain([locale]).collect()
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locale(tag: &str) -> Locale {
        Locale::parse(tag).unwrap()
    }

    #[test]
    fn the_user_s_locale_comes_first_and_the_realm_s_default_last_each_once() {
        let asked = [locale("de"), locale("pl")];
        assert_eq!(
            preferred(Some(locale("pl")), &asked, Some(&locale("en"))),
            [locale("pl"), locale("de"), locale("en")]
        );
        assert_eq!(preferred(None, &[], None), Vec::<Locale>::new());
    }
}
