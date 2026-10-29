//! Accepting organization invitations: an invitation's link starts a login for the invited
//! address, which ends with joining the organization.

use std::str::FromStr;

use async_trait::async_trait;
use kc_authn::vocabulary::field;
use kc_authn::{Form, Message, Page};
use kc_model::{
    AuthenticationSession, AuthenticationSessionId, AuthorizationRequest, Client, EventKind,
    InvitationStatus, MembershipType, Organization, OrganizationId, OrganizationInvitation,
    OrganizationInvitationId, SecretHash, User, UserSession,
};

use kc_oidc::logout::LoggedOut;

use crate::action::{InvitationToken, OpenedLink};
use crate::ending::{Ending, Ready};
use crate::error::LoginResult;
use crate::flows::LoginFlow;
use crate::identity::sso_session;
use crate::service::{Browser, Cookies, Login, LoginService, Outcome, with_note};
use crate::vocabulary::note;

/// A pending invitation with the organization it invites into and the client it leads to,
/// all of them still usable.
struct Invited {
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

    /// Whether `user` is the one invited: the invitation was sent to their e-mail address.
    fn invites(&self, user: &User) -> bool {
        user.email
            .as_ref()
            .is_some_and(|email| email.address == self.invitation.email)
    }

    /// A login for the invitee in `browser`, bound to `binding`: registering an account for the
    /// invited address unless one has it, with the address as hint.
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
            notes: [(note::INVITATION.to_owned(), self.invitation.id.to_string())].into(),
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
            .is_some();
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
        if !invited.invites(&ready.user) {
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

/// Makes the invitee a member, which also proves the invited address theirs, ends the
/// invitation, and signs the browser in.
async fn join(service: &LoginService, ready: Ready<'_>, invited: &Invited) -> LoginResult<Login> {
    let Ready {
        browser,
        client,
        session,
        user,
        sso,
        ..
    } = ready;
    let context = browser.realm.context();
    browser
        .tx
        .organizations()
        .add_member(
            context,
            invited.organization.id,
            user.id,
            MembershipType::Unmanaged,
        )
        .await?;
    let user = with_verified_address(browser, user, &invited.invitation).await?;
    browser
        .tx
        .organization_invitations()
        .delete(context, invited.invitation.id)
        .await?;
    let sso = sso.as_ref().map(|(sso, _)| sso);
    let (user_session, identity) = service
        .sign_in(browser, client, &session, &user, sso)
        .await?;
    let events = recorded(
        service,
        browser,
        client,
        &user,
        &user_session,
        invited.organization.id,
    )
    .await?;
    Ok(Login {
        outcome: Outcome::Redirect(invited.invitation.target.redirect_uri.clone()),
        cookies: Cookies {
            identity,
            ..Cookies::default()
        },
        events,
        mails: Vec::new(),
        cancellable: false,
        restartable: false,
        another_way: false,
        locales: Vec::new(),
        flow: None,
        organization: None,
        logged_out: LoggedOut::default(),
    })
}

/// `user` with the invited address verified: the invitation reached them there.
async fn with_verified_address(
    browser: Browser<'_>,
    user: User,
    invitation: &OrganizationInvitation,
) -> LoginResult<User> {
    let unverified = user.email.as_ref().is_some_and(|email| !email.verified);
    if unverified {
        Ok(browser
            .tx
            .users()
            .update(user.with_email(invitation.email.clone(), true))
            .await?)
    } else {
        Ok(user)
    }
}

/// The events of joining and of signing in.
async fn recorded(
    service: &LoginService,
    browser: Browser<'_>,
    client: &Client,
    user: &User,
    user_session: &UserSession,
    organization: OrganizationId,
) -> LoginResult<Vec<kc_core::Dispatch>> {
    let event = async |kind| {
        service
            .event(
                browser,
                &client.client_id,
                kind,
                Some(user.id),
                Some(user_session.id),
                None,
            )
            .await
    };
    let joined = service
        .joined(
            browser,
            &client.client_id,
            user.id,
            Some(user_session.id),
            &[organization],
        )
        .await?;
    Ok(joined
        .into_iter()
        .chain([event(EventKind::Login).await?])
        .collect())
}
