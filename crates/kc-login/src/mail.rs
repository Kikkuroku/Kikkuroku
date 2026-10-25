use std::time::Duration;

use futures::{StreamExt, TryStreamExt, stream};
use kc_authn::Notification;
use kc_core::Dispatch;
use kc_email::Notice;
use kc_model::vocabulary::attribute;
use kc_model::{AuthenticationSession, Client, EventKind, Locale, UserId};
use kc_oidc::OAuthResult;
use url::Url;

use crate::action::{
    ActionKind, ActionToken, ResetCredentialsLink, UpdateEmailLink, VerifyAccountLink,
    VerifyEmailLink,
};
use crate::error::LoginResult;
use crate::service::{Browser, LoginService};

/// An e-mail the login asks for; send it once the request's transaction committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mail {
    pub to: kc_model::Email,
    /// The language the recipient chose, when they did.
    pub locale: Option<Locale>,
    pub link: Url,
    /// How long the link works.
    pub lifespan: Duration,
    pub kind: MailKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MailKind {
    VerifyEmail,
    /// Confirms the address it is sent to as the user's new one.
    UpdateEmail,
    ResetCredentials,
    /// Confirms linking the identity at `provider` (its display name) to the account.
    LinkAccount {
        provider: String,
    },
}

impl Mail {
    /// What the e-mail templates render.
    pub fn notice(&self) -> Notice<'_> {
        match &self.kind {
            MailKind::VerifyEmail => Notice::VerifyEmail {
                link: &self.link,
                lifespan: self.lifespan,
            },
            MailKind::UpdateEmail => Notice::UpdateEmail {
                address: self.to.as_str(),
                link: &self.link,
                lifespan: self.lifespan,
            },
            MailKind::ResetCredentials => Notice::PasswordReset {
                link: &self.link,
                lifespan: self.lifespan,
            },
            MailKind::LinkAccount { provider } => Notice::LinkAccount {
                provider,
                link: &self.link,
                lifespan: self.lifespan,
            },
        }
    }
}

/// An e-mail with the event of sending it.
pub(crate) struct Outgoing {
    pub(crate) mail: Mail,
    pub(crate) event: Dispatch,
}

/// Where links into a login come from.
#[derive(Clone, Copy)]
struct Links<'a> {
    browser: Browser<'a>,
    client: &'a Client,
    session: &'a AuthenticationSession,
}

impl Links<'_> {
    /// A link carrying a `K` token for `user`, and how long it works.
    fn link<K: ActionKind>(self, user: UserId, kind: K) -> OAuthResult<(Url, Duration)> {
        let issuer = &self.browser.issuer;
        let realm = self.browser.realm;
        ActionToken::new(issuer, realm, user, self.client.client_id.clone(), kind)?
            .from_login(self.session.id)
            .url(issuer)
            .map(|url| (url, K::lifespan(realm)))
    }
}

impl LoginService {
    /// The e-mails `notifications` ask for, with links into `session`.
    pub(crate) async fn outgoing(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        notifications: Vec<Notification>,
    ) -> LoginResult<Vec<Outgoing>> {
        let links = Links {
            browser,
            client,
            session,
        };
        stream::iter(notifications)
            .then(|notification| self.mail(links, notification))
            .try_filter_map(|outgoing| async move { Ok(outgoing) })
            .try_collect()
            .await
    }

    async fn mail(
        &self,
        links: Links<'_>,
        notification: Notification,
    ) -> LoginResult<Option<Outgoing>> {
        let (user, to, kind, (link, lifespan), event) = match notification {
            Notification::VerifyEmail { user, address } => (
                user,
                address.clone(),
                MailKind::VerifyEmail,
                links.link(user, VerifyEmailLink { eml: address })?,
                EventKind::SendVerifyEmail,
            ),
            Notification::ResetCredentials { user, address } => (
                user,
                address.clone(),
                MailKind::ResetCredentials,
                links.link(user, ResetCredentialsLink { eml: address })?,
                EventKind::SendResetPassword,
            ),
            Notification::UpdateEmail {
                user,
                previous,
                address,
            } => (
                user,
                address.clone(),
                MailKind::UpdateEmail,
                links.link(
                    user,
                    UpdateEmailLink {
                        old: previous,
                        eml: address,
                    },
                )?,
                EventKind::SendVerifyEmail,
            ),
            Notification::LinkAccount {
                user,
                address,
                provider,
            } => (
                user,
                address.clone(),
                MailKind::LinkAccount { provider },
                links.link(user, VerifyAccountLink { eml: address })?,
                EventKind::SendIdentityProviderLink,
            ),
            other => {
                tracing::warn!(notification = ?other, "no e-mail for the notification");
                return Ok(None);
            }
        };
        let browser = links.browser;
        let locale = browser
            .tx
            .users()
            .get(browser.realm.context(), user)
            .await?
            .and_then(|user| {
                user.attribute(attribute::LOCALE)
                    .and_then(|locale| Locale::parse(locale).ok())
            });
        let event = self
            .event(
                browser,
                &links.client.client_id,
                event,
                Some(user),
                None,
                None,
            )
            .await?;
        Ok(Some(Outgoing {
            mail: Mail {
                to,
                locale,
                link,
                lifespan,
                kind,
            },
            event,
        }))
    }
}
