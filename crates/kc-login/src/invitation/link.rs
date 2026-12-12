use async_trait::async_trait;
use kc_authn::Message;

use crate::action::{InvitationToken, OpenedLink};
use crate::error::LoginResult;
use crate::identity::sso_session;
use crate::service::{Browser, Login, LoginService, Outcome};

use super::Invited;

#[async_trait]
impl OpenedLink for InvitationToken {
    /// Starts a login for the invited address. Nothing is used up: the invitation ends once
    /// the invitee joins.
    async fn open(
        &self,
        service: &LoginService,
        browser: Browser<'_>,
        _: &str,
        _: bool,
    ) -> LoginResult<Login> {
        let named = |invited: &Invited| {
            invited.invitation.organization_id == self.org && invited.client.client_id == self.azp
        };
        let invited = match Invited::find(browser, self.inv).await? {
            Some(invited) if named(&invited) && self.valid_for(&browser.issuer) => invited,
            _ => return Ok(Login::shown(Outcome::Error(Message::ExpiredLink))),
        };
        let registered = browser
            .tx
            .users()
            .get_by_email(browser.realm.context(), &invited.invitation.email)
            .await?
            .and_then(|holder| holder.email)
            .is_some_and(|email| email.verified);
        let (binding, new_binding) = browser.binding_hash()?;
        let session = browser
            .tx
            .authentication_sessions()
            .create(invited.login(browser, binding, registered))
            .await?;
        let sso = sso_session(
            browser.tx,
            browser.realm,
            browser.issuer.now,
            browser.identity,
        )
        .await?;
        Ok(service
            .proceed(browser, &invited.client, session, sso, None)
            .await?
            .with_binding(new_binding))
    }
}
