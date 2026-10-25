use futures::{StreamExt, TryStreamExt, future, stream};
use kc_email::{Audience, Content, EmailRenderer, Notice};
use kc_login::Mail;
use kc_model::vocabulary::attribute;
use kc_model::{Locale, OutgoingEmail, OutgoingEmailId, Realm, Timestamp, User};
use kc_storage::{StorageError, StorageResult, TenantTransaction};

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

/// The language `user` chose, if they did.
pub(crate) fn chosen_locale(user: &User) -> Option<Locale> {
    user.attribute(attribute::LOCALE)
        .and_then(|locale| Locale::parse(locale).ok())
}

/// The realm's default language, else the server's.
pub(crate) fn realm_locale(realm: &Realm) -> Locale {
    realm.localization.as_ref().map_or_else(
        || Locale::parse(DEFAULT_LOCALE).expect("the default locale is valid"),
        |localization| localization.default_locale.clone(),
    )
}

/// An e-mail rendered for its recipient.
pub(crate) struct Rendered {
    pub(crate) to: kc_model::Email,
    pub(crate) content: Content,
}

/// `mails` rendered with the realm's texts, each in its recipient's language when the realm
/// supports it, else in `fallback`. Empty when the realm has no mail settings.
pub(crate) async fn compose<L: Letter>(
    renderer: &dyn EmailRenderer,
    tx: &dyn TenantTransaction,
    realm: &Realm,
    mails: &[L],
    fallback: &Locale,
) -> StorageResult<Vec<Rendered>> {
    if realm.email.is_none() {
        if !mails.is_empty() {
            tracing::warn!(realm = %realm.name, "the realm has no mail settings; e-mails dropped");
        }
        return Ok(Vec::new());
    }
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
            Ok::<_, StorageError>(match renderer.render(mail.notice(), audience) {
                Ok(content) => Some(Rendered {
                    to: mail.to().clone(),
                    content,
                }),
                Err(err) => {
                    tracing::error!(error = %err, "rendering an e-mail failed");
                    None
                }
            })
        })
        .try_filter_map(|rendered| async move { Ok(rendered) })
        .try_collect()
        .await
}

/// Queues `emails` within `tx`, so that they go out once it committed; wake the outbox job
/// then.
pub(crate) async fn queue(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    emails: Vec<Rendered>,
    now: Timestamp,
) -> StorageResult<()> {
    stream::iter(emails)
        .map(|Rendered { to, content }| {
            OutgoingEmail::new(
                OutgoingEmailId::generate(),
                realm.context(),
                to,
                content.subject.as_str(),
                content.text,
                content.html,
                now,
            )
        })
        .then(|email| tx.outgoing_emails().enqueue(email))
        .try_for_each(|_| future::ready(Ok(())))
        .await
}
