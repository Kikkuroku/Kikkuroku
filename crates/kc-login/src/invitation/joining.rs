use kc_model::{
    Client, EventKind, MembershipType, OrganizationId, OrganizationInvitation, User, UserSession,
};

use kc_oidc::logout::LoggedOut;

use crate::ending::Ready;
use crate::error::LoginResult;
use crate::service::{Browser, Cookies, Login, LoginService, Outcome};

use super::Invited;

/// Makes the invitee a member, which also proves the invited address theirs, ends the
/// invitation, and signs the browser in.
pub(super) async fn join(
    service: &LoginService,
    ready: Ready<'_>,
    invited: &Invited,
) -> LoginResult<Login> {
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
