use kc_authn::Message;
use kc_model::{
    AuthenticationSession, AuthenticationSessionId, AuthorizationRequest, Client, EventKind,
    OidcRequest, ProtocolRequest,
};
use kc_oidc::authorize::{Completion, establish_session};
use kc_oidc::grant::{decide_device, pending_device};
use kc_oidc::logout::LoggedOut;
use url::Url;

use crate::error::{LoginError, LoginResult};
use crate::identity::{SsoSecret, sso_session};
use crate::vocabulary::note;

use super::LoginService;
use super::browser::{Browser, Cookies};
use super::finish::with_value;
use super::identify::identity_of;
use super::login::{Login, Outcome};

impl LoginService {
    /// Starts a login that approves the device `user_code` names (RFC 8628) instead of
    /// issuing a code.
    pub async fn verify_device(&self, browser: Browser<'_>, user_code: &str) -> LoginResult<Login> {
        let context = browser.realm.context();
        let now = browser.issuer.now;
        let invalid = || Ok(Login::shown(Outcome::Error(Message::InvalidRequest)));
        let Some(device) = pending_device(browser.tx, browser.realm, user_code, now).await? else {
            return invalid();
        };
        let Some(client) = browser
            .tx
            .clients()
            .get(context, device.client_id)
            .await?
            .filter(|client| client.enabled)
        else {
            return invalid();
        };
        let (binding, new_binding) = browser.binding_hash()?;
        let verification = Url::parse(browser.issuer.url)
            .map_err(|_| LoginError::internal("the issuer is not a URL"))?;
        let expires_at = browser.login_expiry();
        let request = AuthorizationRequest::new(ProtocolRequest::OpenIdConnect(OidcRequest {
            scope: device.scope.clone(),
            ..OidcRequest::new(verification)
        }));
        let session = AuthenticationSession::new(
            AuthenticationSessionId::generate(),
            context,
            binding,
            client.id,
            request,
            now,
            expires_at,
        );
        let session = browser
            .tx
            .authentication_sessions()
            .create(with_value(session, note::DEVICE_USER_CODE, user_code))
            .await?;
        let sso = sso_session(
            browser.tx,
            browser.realm,
            browser.issuer.now,
            browser.identity,
        )
        .await?;
        let login = self.proceed(browser, &client, session, sso, None).await?;
        Ok(login.with_binding(new_binding))
    }

    pub(super) async fn approve_device(
        &self,
        browser: Browser<'_>,
        client: &Client,
        completion: &Completion<'_>,
        user_code: &str,
        secret: &SsoSecret,
    ) -> LoginResult<Login> {
        let Completion { session, user, .. } = *completion;
        let user_session = establish_session(completion).await?;
        let decided = decide_device(
            browser.tx,
            browser.realm,
            user_code,
            Some(&user_session),
            browser.issuer.now,
        )
        .await?;
        browser
            .tx
            .authentication_sessions()
            .delete(browser.realm.context(), session.id)
            .await?;
        if !decided {
            return Ok(Login::shown(Outcome::Error(Message::SessionExpired)));
        }
        let event = self
            .event(
                browser,
                &client.client_id,
                EventKind::Login,
                Some(user.id),
                Some(user_session.id),
                None,
            )
            .await?;
        Ok(Login {
            outcome: Outcome::DeviceApproved,
            cookies: Cookies {
                binding: None,
                identity: identity_of(browser, &user_session, secret),
                restart: None,
            },
            events: vec![event],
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
}
