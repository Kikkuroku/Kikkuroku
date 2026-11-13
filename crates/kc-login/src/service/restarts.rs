use kc_authn::Message;
use kc_core::{Dispatch, security_log};
use kc_model::{
    AuthenticationSession, AuthenticationSessionId, Client, ClientIdentifier, EventKind,
};
use kc_oidc::Params;
use kc_oidc::vocabulary::param;

use crate::error::LoginResult;
use crate::flows::LoginFlow;
use crate::restart::restart_params;

use super::LoginService;
use super::browser::Browser;
use super::login::{Login, Outcome};

impl LoginService {
    /// Starts the login of `session` over in the browser flow, forgetting the user it knew.
    pub(super) async fn restart(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: AuthenticationSession,
    ) -> LoginResult<Login> {
        let user = session.user_id;
        let event = self
            .event(
                browser,
                &client.client_id,
                EventKind::RestartAuthentication,
                user,
                None,
                None,
            )
            .await?;
        let login = self
            .again(browser, client, LoginFlow::Browser.restart(session))
            .await?;
        Ok(login.with_event(Some(event)))
    }

    /// Records that a login started over from its restart cookie, for the client it is for.
    async fn restarted(
        &self,
        browser: Browser<'_>,
        params: &Params,
    ) -> LoginResult<Option<Dispatch>> {
        let Some(client) = params
            .get(param::CLIENT_ID)
            .and_then(|client| client.parse::<ClientIdentifier>().ok())
        else {
            return Ok(None);
        };
        Ok(Some(
            self.event(
                browser,
                &client,
                EventKind::RestartAuthentication,
                None,
                None,
                None,
            )
            .await?,
        ))
    }

    /// The live session `id` of this browser and its enabled client; otherwise the login the
    /// browser goes on with: a fresh one from the restart cookie, or the expiry page.
    pub(crate) async fn resume(
        &self,
        browser: Browser<'_>,
        id: AuthenticationSessionId,
    ) -> LoginResult<Result<(AuthenticationSession, Client), Login>> {
        let context = browser.realm.context();
        let expired = || Ok(Err(Login::shown(Outcome::Error(Message::SessionExpired))));
        let Some(session) = browser
            .tx
            .authentication_sessions()
            .get(context, id, browser.issuer.now)
            .await?
        else {
            return match restart_params(&browser.issuer, browser.restart) {
                Some(params) => {
                    let login = Box::pin(self.authorize(browser, &params)).await?;
                    let event = self.restarted(browser, &params).await?;
                    Ok(Err(login.with_event(event)))
                }
                None => expired(),
            };
        };
        if !browser.owns(&session) {
            security_log::record(security_log::kind::FOREIGN_BROWSER);
            return expired();
        }
        match browser
            .tx
            .clients()
            .get(context, session.client_id)
            .await?
            .filter(|client| client.enabled)
        {
            Some(client) => Ok(Ok((session, client))),
            None => expired(),
        }
    }
}
