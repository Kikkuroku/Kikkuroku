use futures::{StreamExt, TryStreamExt, stream};
use kc_email::{Audience, Email, Mailbox, Notice};
use kc_login::Mail;
use kc_model::realm::SmtpSettings;
use kc_model::{Locale, Realm};
use kc_storage::TenantTransaction;

use crate::error::ApiError;
use crate::state::AppState;

/// The language of pages and e-mails when nothing else decides.
const DEFAULT_LOCALE: &str = "en";

/// An e-mail to render: its recipient, their language and what it tells them.
pub(crate) trait Letter: Sync {
    fn to(&self) -> &kc_model::Email;

    /// The language the recipient chose, when they did.
    fn locale(&self) -> Option<&Locale>;

    fn notice(&self) -> Notice<'_>;
}

impl Letter for Mail {
    fn to(&self) -> &kc_model::Email {
        &self.to
    }

    fn locale(&self) -> Option<&Locale> {
        self.locale.as_ref()
    }

    fn notice(&self) -> Notice<'_> {
        Mail::notice(self)
    }
}

/// The realm's default language, else the server's.
pub(crate) fn realm_locale(realm: &Realm) -> Locale {
    realm.localization.as_ref().map_or_else(
        || Locale::parse(DEFAULT_LOCALE).expect("the default locale is valid"),
        |localization| localization.default_locale.clone(),
    )
}

/// `mails` rendered with the realm's texts, each in its recipient's language when the realm
/// supports it, else in `fallback`. Empty when the realm has no mail settings.
pub(crate) async fn compose<L: Letter>(
    state: &AppState,
    tx: &dyn TenantTransaction,
    realm: &Realm,
    mails: &[L],
    fallback: &Locale,
) -> Result<Vec<Email>, ApiError> {
    let Some(settings) = realm.email.as_ref().filter(|_| !mails.is_empty()) else {
        if !mails.is_empty() {
            tracing::warn!(realm = %realm.name, "the realm has no mail settings; e-mails dropped");
        }
        return Ok(Vec::new());
    };
    let renderer = state.oidc().emails.as_ref();
    let supported = &renderer.locales();
    stream::iter(mails)
        .then(|mail| async move {
            let locale = mail
                .locale()
                .cloned()
                .filter(|locale| match &realm.localization {
                    Some(localization) => localization.supports(locale),
                    None => supported.contains(&locale.as_str()),
                })
                .unwrap_or_else(|| fallback.clone());
            let texts = tx
                .localizations()
                .get(realm.context(), &locale)
                .await?
                .map(|texts| texts.texts)
                .unwrap_or_default();
            let audience = Audience {
                realm,
                locale: &locale,
                texts: &texts,
            };
            Ok::<_, ApiError>(match renderer.render(mail.notice(), audience) {
                Ok(content) => Some(Email::from_realm(
                    settings,
                    Mailbox::new(mail.to().clone()),
                    content,
                )),
                Err(err) => {
                    tracing::error!(error = %err, "rendering an e-mail failed");
                    None
                }
            })
        })
        .try_filter_map(|email| async move { Ok(email) })
        .try_collect()
        .await
}

/// Sends `emails` through the realm's mail settings in the background, so that responses take
/// as long whether they sent an e-mail or not.
pub(crate) fn deliver(state: &AppState, settings: Option<&SmtpSettings>, emails: Vec<Email>) {
    let Some(settings) = settings.filter(|_| !emails.is_empty()) else {
        return;
    };
    match state.oidc().senders.sender(settings) {
        Ok(sender) => {
            tokio::spawn(async move {
                stream::iter(emails)
                    .for_each(|email| {
                        let sender = sender.clone();
                        async move {
                            sender.send(&email).await.unwrap_or_else(|err| {
                                tracing::error!(error = %err, kind = ?err.kind(), "sending an e-mail failed");
                            });
                        }
                    })
                    .await;
            });
        }
        Err(err) => tracing::error!(error = %err, "the realm's mail settings cannot be used"),
    }
}
