use kc_core::requested_scopes;
use kc_model::{AuthenticationSession, Client, User, UserSession};

use crate::consent;
use crate::error::LoginResult;
use crate::vocabulary::note;

use super::LoginService;
use super::begin::login_request;
use super::browser::Browser;

/// What a login is for when only the user may finish it: joining an organization, required
/// actions of their own, approving a device.
const FOR_THE_USER: [&str; 3] = [
    note::INVITATION,
    note::END_AFTER_ACTIONS,
    note::DEVICE_USER_CODE,
];

impl LoginService {
    /// The single sign-on session `session` may use at `client`. One someone else acts in signs
    /// in only to clients that allow impersonation, and only when nothing is left to the user:
    /// no fresh authentication, required action or consent. Otherwise the login asks for the
    /// user as if the browser had no session.
    pub(super) async fn usable_sso(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        sso: Option<(UserSession, User)>,
    ) -> LoginResult<Option<(UserSession, User)>> {
        Ok(match sso {
            Some((user_session, user)) if user_session.impersonated_by.is_some() => self
                .open_to_impersonators(browser, client, session, (&user_session, &user))
                .await?
                .then_some((user_session, user)),
            sso => sso,
        })
    }

    async fn open_to_impersonators(
        &self,
        browser: Browser<'_>,
        client: &Client,
        session: &AuthenticationSession,
        (user_session, user): (&UserSession, &User),
    ) -> LoginResult<bool> {
        let request = &session.request;
        let for_the_user = request.action.is_some()
            || request.max_age.is_some()
            || FOR_THE_USER
                .iter()
                .any(|note| session.notes.contains_key(*note));
        if for_the_user || !client.allows_impersonation() {
            return Ok(false);
        }
        let login_request = login_request(browser, Some(user_session))?;
        let scopes =
            requested_scopes(browser.tx, browser.realm.context(), client, request.scope()).await?;
        let ctx = self.flow_context(browser, client, &login_request, &scopes);
        let session = AuthenticationSession {
            user_id: Some(user.id),
            ..session.clone()
        };
        let standing = self.standing(browser, ctx, &session).await?;
        if self.actions.due(ctx, &standing, &session, user).await? {
            return Ok(false);
        }
        let missing = consent::missing(browser, client, &session, user).await?;
        Ok(missing.scopes.is_empty())
    }
}
