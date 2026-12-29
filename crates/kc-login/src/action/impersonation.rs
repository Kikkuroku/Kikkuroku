use async_trait::async_trait;
use kc_authn::Message;
use kc_model::{Client, SingleUseEntry, User, UserSession};
use kc_oidc::impersonation::{ImpersonationToken, still_open};
use kc_oidc::logout::LoggedOut;
use kc_oidc::single_use;

use super::registry::OpenedLink;
use crate::error::LoginResult;
use crate::identity::{SsoSecret, sso_session};
use crate::service::{
    Browser, Cookies, Identity, Login, LoginService, Navigation, Outcome, end_sessions,
};
use crate::vocabulary::action_token;

#[async_trait]
impl OpenedLink for ImpersonationToken {
    /// Signs the browser in as the user for whoever asked for the link, and sends it to the
    /// client. The session the browser had ends, unless it is the one they act from.
    async fn open(
        &self,
        service: &LoginService,
        browser: Browser<'_>,
        _: &str,
        _: bool,
    ) -> LoginResult<Login> {
        let expired = || Ok(Login::error(Message::ExpiredLink));
        if browser.navigation != Navigation::TopLevel || !self.valid_for(&browser.issuer) {
            return expired();
        }
        let Some((client, _)) = destination(self, browser).await? else {
            return expired();
        };
        let now = browser.issuer.now;
        let secret = SsoSecret::generate()?;
        let session = UserSession {
            ip_address: browser.ip_address,
            ..self
                .session(browser.realm, now)
                .with_user_agent(browser.user_agent.cloned())
                .with_browser(secret.hash().clone())
        };
        let acting = still_open(browser.tx, browser.realm.context(), &session, now).await?;
        if !acting || !use_up(self, browser).await? {
            return expired();
        }
        let logged_out = replace(self, browser).await?;
        let session = browser.tx.user_sessions().create(session).await?;
        let event = service
            .impersonated(browser, &client.client_id, &session, &self.act)
            .await?;
        let identity = secret.cookie(&session, None).map(|cookie| Identity {
            value: cookie.value(),
            expires_at: session.expires_at,
            persistent: false,
        });
        let login = Login::shown(Outcome::Redirect(self.back.clone()));
        Ok(Login {
            cookies: Cookies {
                identity,
                ..Cookies::default()
            },
            ..login
        }
        .with_event(Some(event))
        .with_logged_out(logged_out))
    }
}

/// Ends the session the browser had, unless whoever opens `token` acts from it.
async fn replace(token: &ImpersonationToken, browser: Browser<'_>) -> LoginResult<LoggedOut> {
    let now = browser.issuer.now;
    let current = sso_session(browser.tx, browser.realm, now, browser.identity)
        .await?
        .map(|(session, _)| session.id)
        .filter(|session| *session != token.act.sid);
    end_sessions(browser, current.into_iter().collect()).await
}

/// The client and the user of `token`, while the user may be impersonated there and the client
/// still answers where the link leads.
async fn destination(
    token: &ImpersonationToken,
    browser: Browser<'_>,
) -> LoginResult<Option<(Client, User)>> {
    let realm = browser.realm.context();
    let client = browser
        .tx
        .clients()
        .get_by_client_id(realm, &token.azp)
        .await?
        .filter(|client| client.enabled && client.allows_impersonation())
        .filter(|client| client.home_url.as_ref() == Some(&token.back) || registers(client, token));
    let user = browser
        .tx
        .users()
        .get(realm, token.sub)
        .await?
        .filter(|user| user.enabled && !user.is_service_account());
    Ok(client.zip(user))
}

fn registers(client: &Client, token: &ImpersonationToken) -> bool {
    client
        .oidc()
        .is_some_and(|oidc| oidc.redirect_uris.contains(&token.back))
}

/// Marks `token` used; `false` when it was before.
async fn use_up(token: &ImpersonationToken, browser: Browser<'_>) -> LoginResult<bool> {
    let Some(expires_at) = token.expires_at() else {
        return Ok(false);
    };
    let key = single_use::key(action_token::SINGLE_USE, &[token.jti.as_str()]);
    let entry = SingleUseEntry::new(browser.realm.context(), key, expires_at);
    Ok(browser
        .tx
        .single_use()
        .put_if_absent(entry, browser.issuer.now)
        .await?)
}
