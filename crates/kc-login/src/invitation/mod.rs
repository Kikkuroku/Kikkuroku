//! Accepting organization invitations: an invitation's link starts a login for the invited
//! address, which ends with joining the organization.

mod joining;
mod link;

use std::str::FromStr;

use async_trait::async_trait;
use kc_authn::builtin::registered_user_id;
use kc_authn::vocabulary::{field, note as authn_note};
use kc_authn::{Form, Message, Page};
use kc_model::{
    AuthenticationSession, AuthenticationSessionId, AuthorizationRequest, Client, InvitationStatus,
    Organization, OrganizationInvitation, OrganizationInvitationId, SecretHash, User,
};

use crate::ending::{Ending, Ready};
use crate::error::LoginResult;
use crate::flows::LoginFlow;
use crate::service::{Browser, Login, LoginService, Outcome, with_note};
use crate::vocabulary::note;

use self::joining::join;

/// A pending invitation with the organization it invites into and the client it leads to,
/// all of them still usable.
pub(super) struct Invited {
    invitation: OrganizationInvitation,
    organization: Organization,
    client: Client,
}

impl Invited {
    /// The invitation `id`, if it can still be accepted in `browser`'s realm.
    async fn find(browser: Browser<'_>, id: OrganizationInvitationId) -> LoginResult<Option<Self>> {
        let context = browser.realm.context();
        let now = browser.issuer.now;
        let Some(invitation) = browser
            .tx
            .organization_invitations()
            .get(context, id)
            .await?
            .filter(|invitation| invitation.status(now) == InvitationStatus::Pending)
        else {
            return Ok(None);
        };
        let organization = browser
            .tx
            .organizations()
            .get(context, invitation.organization_id)
            .await?
            .filter(|organization| organization.enabled && browser.realm.organizations_enabled);
        let client = browser
            .tx
            .clients()
            .get(context, invitation.target.client_id)
            .await?
            .filter(|client| client.enabled);
        Ok(organization.zip(client).map(|(organization, client)| Self {
            invitation,
            organization,
            client,
        }))
    }

    /// Whether `user` is the one invited in `session`: the invitation was sent to their e-mail
    /// address, which they verified, or with which this very login registered them. An account
    /// that only claims the address is not the invitee.
    fn invites(&self, session: &AuthenticationSession, user: &User) -> bool {
        user.email.as_ref().is_some_and(|email| {
            email.address == self.invitation.email
                && (email.verified || user.id == registered_user_id(session.id))
        })
    }

    /// A login for the invitee in `browser`, bound to `binding`: registering an account for the
    /// invited address unless one has it verified (`registered`). The address is the hint, and the only one the login
    /// registers an account with.
    fn login(
        &self,
        browser: Browser<'_>,
        binding: SecretHash,
        registered: bool,
    ) -> AuthenticationSession {
        let request = AuthorizationRequest {
            login_hint: Some(self.invitation.email.to_string()),
            ..AuthorizationRequest::openid_connect(self.invitation.target.redirect_uri.clone())
        };
        let session = AuthenticationSession {
            notes: [
                (note::INVITATION.to_owned(), self.invitation.id.to_string()),
                (
                    authn_note::INVITED_ADDRESS.to_owned(),
                    self.invitation.email.to_string(),
                ),
            ]
            .into(),
            ..AuthenticationSession::new(
                AuthenticationSessionId::generate(),
                browser.realm.context(),
                binding,
                self.client.id,
                request,
                browser.issuer.now,
                browser.login_expiry(),
            )
        };
        if registered {
            session
        } else {
            LoginFlow::Registration.restart(session)
        }
    }
}

/// Asks the invitee to join the organization, then joins it, signs the browser in and leads
/// to where the invitation lands, without answering the client.
pub(crate) struct Joining;

#[async_trait]
impl Ending for Joining {
    fn answering(&self, session: &AuthenticationSession) -> bool {
        session.notes.contains_key(note::JOIN_PHASE)
    }

    async fn end(&self, service: &LoginService, ready: Ready<'_>) -> LoginResult<Login> {
        let browser = ready.browser;
        let invited = match invitation_of(&ready.session) {
            Some(id) => Invited::find(browser, id).await?,
            None => None,
        };
        let Some(invited) = invited else {
            return abandon(browser, &ready.session, Message::ExpiredLink).await;
        };
        if !invited.invites(&ready.session, &ready.user) {
            return abandon(
                browser,
                &ready.session,
                Message::InvitationForAnotherAddress,
            )
            .await;
        }
        match ready.answer.as_ref().map(accepted) {
            None => {
                let page = Page::JoinOrganization {
                    organization: invited.organization.name.clone(),
                };
                let session = with_note(ready.session, note::JOIN_PHASE);
                service
                    .show(browser, ready.client, session, page, Vec::new())
                    .await
            }
            Some(false) => abandon(browser, &ready.session, Message::AccessDenied).await,
            Some(true) => join(service, ready, &invited).await,
        }
    }
}

fn invitation_of(session: &AuthenticationSession) -> Option<OrganizationInvitationId> {
    session
        .notes
        .get(note::INVITATION)
        .and_then(|id| OrganizationInvitationId::from_str(id).ok())
}

fn accepted(form: &Form) -> bool {
    form.get(field::JOIN) == Some(field::JOIN_ACCEPT)
}

/// Ends the login with `message`.
async fn abandon(
    browser: Browser<'_>,
    session: &AuthenticationSession,
    message: Message,
) -> LoginResult<Login> {
    browser
        .tx
        .authentication_sessions()
        .delete(browser.realm.context(), session.id)
        .await?;
    Ok(Login::shown(Outcome::Error(message)))
}
