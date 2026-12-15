use kc_authn::vocabulary::note as authn_note;
use kc_authn::{LoginRequest, Message};
use kc_model::{
    AcrValue, AuthenticationLevel, AuthenticationSession, AuthenticationSessionId,
    AuthorizationRequest, Client, Prompt, Realm, Timestamp, UserSession,
};
use kc_oidc::Reason;
use kc_storage::TenantTransaction;
use url::Url;

use crate::error::{LoginError, LoginResult};
use crate::flows::LoginFlow;
use crate::identity::sso_session;

use super::LoginService;
use super::authorize::refusal_of;
use super::browser::Browser;
use super::finish::with_value;
use super::login::Login;

fn hinted(session: AuthenticationSession, hint: Option<String>) -> AuthenticationSession {
    match hint {
        Some(alias) => with_value(session, authn_note::ORGANIZATION_HINT, &alias),
        None => session,
    }
}

/// What the flows learn of `browser`'s request.
pub(super) fn login_request(
    browser: Browser<'_>,
    sso: Option<&UserSession>,
) -> LoginResult<LoginRequest> {
    Ok(LoginRequest {
        now: browser.issuer.now,
        ip_address: browser.ip_address,
        sso: sso.cloned(),
        issuer: Url::parse(browser.issuer.url)
            .map_err(|_| LoginError::internal("the issuer is not a URL"))?,
        client_certificate: browser.client_certificate.cloned(),
        compensations: browser.compensations.clone(),
    })
}

impl LoginService {
    /// Starts a login answering `request` of `client`: silently for `prompt=none`, else
    /// through the flow; `restart` lets it start over once its session expires.
    pub(super) async fn begin(
        &self,
        browser: Browser<'_>,
        client: Client,
        request: AuthorizationRequest,
        hint: Option<String>,
        restart: Option<(String, Timestamp)>,
    ) -> LoginResult<Login> {
        let context = browser.realm.context();
        let acr = request.acr.clone().or_defaults(client.default_acr_values());
        let requested_level = match acr.level(client.acr_levels(browser.realm)) {
            Ok(level) => level,
            Err(unknown) => {
                tracing::debug!(acr = %unknown, "essential acr value without a level");
                return Ok(Login::shown(refusal_of(
                    browser,
                    &client,
                    &request,
                    Reason::UnmetAuthenticationRequirements,
                )));
            }
        };
        let request = AuthorizationRequest { acr, ..request };
        let (binding, new_binding) = browser.binding_hash()?;
        let sso = sso_session(
            browser.tx,
            browser.realm,
            browser.issuer.now,
            browser.identity,
        )
        .await?;
        let now = browser.issuer.now;
        let silent = request.prompt.contains(&Prompt::None);
        let registering = request.prompt.contains(&Prompt::Create);
        let expires_at = if silent { now } else { browser.login_expiry() };
        let session = hinted(
            AuthenticationSession::new(
                AuthenticationSessionId::generate(),
                context,
                binding,
                client.id,
                request,
                now,
                expires_at,
            )
            .with_requested_level(requested_level),
            hint,
        );
        if silent {
            let login = Box::pin(self.silently(browser, &client, session, sso)).await?;
            return Ok(login.with_binding(new_binding));
        }
        if registering && !LoginFlow::Registration.allowed(browser.realm) {
            return Ok(Login::error(Message::RegistrationNotAllowed).with_binding(new_binding));
        }
        let session = browser
            .tx
            .authentication_sessions()
            .create(if registering {
                LoginFlow::Registration.restart(session)
            } else {
                session
            })
            .await?;
        let login = self.proceed(browser, &client, session, sso, None).await?;
        Ok(restart
            .into_iter()
            .fold(login.with_binding(new_binding), Login::with_restart))
    }

    /// The `acr` values clients can ask `realm` for: its mapped values, then the levels its
    /// browser flow guards as numbers, single sign-on included.
    pub async fn supported_acr_values(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
    ) -> LoginResult<Vec<AcrValue>> {
        let flow = match realm.flows.browser {
            Some(id) => tx.authentication_flows().get(realm.context(), id).await?,
            None => None,
        };
        let levels = flow
            .map(|flow| self.levels(&flow))
            .transpose()?
            .unwrap_or_default();
        let guarded: Vec<AuthenticationLevel> = levels.levels().collect();
        let numbered = if guarded.is_empty() {
            vec![AuthenticationLevel::AUTHENTICATED]
        } else {
            guarded
        };
        Ok(realm
            .acr_levels
            .values()
            .cloned()
            .chain(
                [AuthenticationLevel::SINGLE_SIGN_ON]
                    .into_iter()
                    .chain(numbered)
                    .map(AcrValue::from),
            )
            .fold(Vec::new(), |values, acr| {
                if values.contains(&acr) {
                    values
                } else {
                    values.into_iter().chain([acr]).collect()
                }
            }))
    }
}
