use async_trait::async_trait;
use kc_authn::Message;
use kc_core::user_profile::{Claimed, release_unverified};

use crate::action::{InvitationToken, OpenedLink};
use crate::error::LoginResult;
use crate::identity::sso_session;
use crate::service::{Browser, Login, LoginService, Outcome};

use super::Invited;

#[async_trait]
impl OpenedLink for InvitationToken {
    /// Starts a login for the invited address. Nothing is used up: the invitation ends once
    /// the invitee joins. The link proves the address the opener's: an account that verified it
    /// signs in, one that only claims it loses it and the invitee registers, and where such an
    /// account cannot be without the address the login does not start.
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
        let claimed =
            release_unverified(browser.tx, browser.realm, &invited.invitation.email).await?;
        let (registered, released) = match claimed {
            Claimed::Free => (false, None),
            Claimed::Verified(_) => (true, None),
            Claimed::Released(claimant) => (false, Some(claimant)),
            Claimed::Stuck(_) => {
                return Ok(Login::shown(Outcome::Error(Message::AuthenticationFailed)));
            }
        };
        let event = match released {
            Some(claimant) => Some(
                service
                    .released(browser, &invited.client.client_id, &claimant)
                    .await?,
            ),
            None => None,
        };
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
            .with_binding(new_binding)
            .with_event(event))
    }
}
