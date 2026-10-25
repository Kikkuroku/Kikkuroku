use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use kc_admin_api::AdminError;
use kc_admin_api::user_mail::{MailTestFailure, UserMail, UserMailDelivery, UserMailNotice};
use kc_email::{Mailbox, Notice};
use kc_login::action::{ActionKind, ActionToken, VerifyEmailLink, execute_actions_link};
use kc_model::vocabulary::attribute;
use kc_model::{Email, Locale, Realm, User};
use kc_oidc::Issuer;
use kc_storage::TenantTransaction;
use url::Url;

use crate::error::ApiError;
use crate::routes::mail::{self, Letter, Rendered};
use crate::state::AppState;

/// Separates the names of the actions an e-mail lists.
const ACTION_SEPARATOR: &str = ", ";

/// Mails what administrators send users through each realm's mail settings, in the user's
/// language when they chose one.
#[derive(Clone)]
pub(crate) struct MailedUserNotices {
    state: AppState,
}

impl MailedUserNotices {
    pub(crate) fn new(state: AppState) -> Self {
        Self { state }
    }

    async fn emails(
        &self,
        tx: &dyn TenantTransaction,
        notice: &UserMailNotice,
    ) -> Result<Vec<Rendered>, ApiError> {
        let realm = &notice.realm;
        let Some(to) = notice
            .user
            .email
            .as_ref()
            .map(|email| email.address.clone())
        else {
            return Ok(Vec::new());
        };
        let keys = self.state.oidc().keys.key_ring(tx, realm.context()).await?;
        let issuer = Issuer {
            url: &notice.issuer,
            keys: &keys,
            now: Utc::now(),
        };
        let user = &notice.user;
        let letter = match &notice.mail {
            UserMail::ExecuteActions { actions, redirect } => {
                let aliases = actions.iter().map(|action| action.alias.clone()).collect();
                let link = execute_actions_link(
                    &issuer,
                    realm,
                    &notice.client,
                    user.id,
                    aliases,
                    redirect.clone(),
                )?
                .ok_or_else(ApiError::internal)?;
                UserLetter {
                    to,
                    locale: chosen_locale(user),
                    link,
                    lifespan: realm.tokens.action_tokens.admin_issued,
                    actions: Some(
                        actions
                            .iter()
                            .map(|action| action.name.as_str())
                            .collect::<Vec<_>>()
                            .join(ACTION_SEPARATOR),
                    ),
                }
            }
            UserMail::VerifyEmail => UserLetter {
                link: ActionToken::new(
                    &issuer,
                    realm,
                    user.id,
                    notice.client.client_id.clone(),
                    VerifyEmailLink { eml: to.clone() },
                )?
                .url(&issuer)?,
                to,
                locale: chosen_locale(user),
                lifespan: VerifyEmailLink::lifespan(realm),
                actions: None,
            },
        };
        mail::compose(
            &self.state,
            tx,
            realm,
            &[letter],
            &mail::realm_locale(realm),
        )
        .await
    }
}

impl fmt::Debug for MailedUserNotices {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailedUserNotices").finish_non_exhaustive()
    }
}

#[async_trait]
impl UserMailDelivery for MailedUserNotices {
    fn reaches(&self, realm: &Realm) -> bool {
        realm.email.is_some()
    }

    async fn queue(
        &self,
        tx: &dyn TenantTransaction,
        notice: UserMailNotice,
    ) -> Result<(), AdminError> {
        let emails = self.emails(tx, &notice).await.map_err(|err| {
            tracing::error!(error = ?err, "an e-mail to a user could not be composed");
            AdminError::internal()
        })?;
        Ok(mail::queue(tx, &notice.realm, emails, Utc::now()).await?)
    }

    fn flush(&self) {
        self.state.outbox().wake();
    }

    async fn test(&self, realm: &Realm, to: &Email) -> Result<(), MailTestFailure> {
        let failure = |err: &dyn fmt::Display| MailTestFailure(err.to_string());
        let settings = realm.email.as_ref().ok_or_else(|| failure(&NO_SETTINGS))?;
        let tx = self
            .state
            .store()
            .begin(realm.context().tenant())
            .await
            .map_err(|err| failure(&err))?;
        let letter = TestLetter { to: to.clone() };
        let emails = mail::compose(
            &self.state,
            tx.as_ref(),
            realm,
            &[letter],
            &mail::realm_locale(realm),
        )
        .await
        .map_err(|_| failure(&NOT_RENDERED));
        tx.rollback().await.map_err(|err| failure(&err))?;
        let sender = self
            .state
            .oidc()
            .senders
            .sender(settings)
            .map_err(|err| failure(&err))?;
        for Rendered { to, content } in emails? {
            let email = kc_email::Email::from_realm(settings, Mailbox::new(to), content);
            sender.send(&email).await.map_err(|err| failure(&err))?;
        }
        Ok(())
    }
}

const NO_SETTINGS: &str = "the realm has no mail settings";
const NOT_RENDERED: &str = "the test e-mail could not be rendered";

/// An e-mail asking a user to do something through a link.
struct UserLetter {
    to: Email,
    locale: Option<Locale>,
    link: Url,
    lifespan: Duration,
    /// The names of the actions to complete, listed; `None` for a verification e-mail.
    actions: Option<String>,
}

impl Letter for UserLetter {
    fn to(&self) -> &Email {
        &self.to
    }

    fn locale(&self) -> Option<&Locale> {
        self.locale.as_ref()
    }

    fn notice(&self) -> Notice<'_> {
        match &self.actions {
            Some(actions) => Notice::ExecuteActions {
                actions,
                link: &self.link,
                lifespan: self.lifespan,
            },
            None => Notice::VerifyEmail {
                link: &self.link,
                lifespan: self.lifespan,
            },
        }
    }
}

/// The realm's test e-mail.
struct TestLetter {
    to: Email,
}

impl Letter for TestLetter {
    fn to(&self) -> &Email {
        &self.to
    }

    fn locale(&self) -> Option<&Locale> {
        None
    }

    fn notice(&self) -> Notice<'_> {
        Notice::TestConnection
    }
}

/// The language `user` chose, if they did.
fn chosen_locale(user: &User) -> Option<Locale> {
    user.attribute(attribute::LOCALE)
        .and_then(|locale| Locale::parse(locale).ok())
}
