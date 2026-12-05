use chrono::TimeDelta;
use kc_authn::Message;
use kc_model::{
    Alias, AuthorizationRequest, Client, ClientIdentifier, ClientScope, ProtocolRequest,
};
use kc_oidc::authorize::{
    AuthorizationResponse, AuthorizeError, RequestObjectContext, ResponseTarget, Unpacked, resolve,
    validate, with_id_token_hint,
};
use kc_oidc::client_policy::{PolicyEvent, enforce};
use kc_oidc::organization::OrganizationScope;
use kc_oidc::vocabulary::param;
use kc_oidc::{GrantedScopes, OAuthError, OAuthResult, Params, Reason, ScopeRequest};
use kc_saml::Received;

use crate::error::LoginResult;
use crate::restart::restart_cookie;
use crate::saml;

use super::LoginService;
use super::browser::Browser;
use super::login::{Login, Outcome};

/// The refusal of `request` that a client policy did not allow.
fn policy_refusal(request: &AuthorizationRequest, error: OAuthError) -> AuthorizeError {
    match request.oidc() {
        Some(oidc) => AuthorizeError::Redirect {
            target: Box::new(ResponseTarget::of(oidc)),
            error,
        },
        None => AuthorizeError::Show(error),
    }
}

/// The client's answer to `request` refusing it for `reason`: the OpenID Connect error
/// response, or the SAML failure response.
pub(crate) fn refusal_of(
    browser: Browser<'_>,
    client: &Client,
    request: &AuthorizationRequest,
    reason: Reason,
) -> Outcome {
    match &request.protocol {
        ProtocolRequest::OpenIdConnect(oidc) => {
            responded(ResponseTarget::of(oidc).error(&browser.responder(), &reason.into()))
        }
        ProtocolRequest::Saml(saml) => saml::refusal(browser, client, saml, &reason),
    }
}

/// The client's authorization response, or the error page when signing it failed.
pub(crate) fn responded(response: OAuthResult<AuthorizationResponse>) -> Outcome {
    response.map_or_else(
        |error| {
            tracing::error!(%error, "authorization response not signed");
            Outcome::Error(Message::InvalidRequest)
        },
        Outcome::Respond,
    )
}

/// The response to a refused authorization request.
pub(super) fn refused(browser: Browser<'_>, err: AuthorizeError) -> Login {
    match err {
        AuthorizeError::Show(error) => {
            tracing::debug!(%error, "authorization request refused");
            Login::shown(Outcome::Error(Message::InvalidRequest))
        }
        AuthorizeError::Redirect { target, error } => {
            Login::shown(responded(target.error(&browser.responder(), &error)))
        }
    }
}

/// The alias of the one organization the request's organization scope names, which
/// identity-first login routes by.
fn organization_hint(
    client: &Client,
    realm_scopes: Vec<ClientScope>,
    params: &Params,
) -> Option<String> {
    let request = ScopeRequest::parse(params.get(param::SCOPE));
    let granted = GrantedScopes::grant(client, realm_scopes, &request).ok()?;
    OrganizationScope::of(&granted, &request)?
        .named()
        .map(str::to_owned)
}

impl LoginService {
    /// The parameters of the authorization request in `params`: pushed, from a request object,
    /// or as sent.
    async fn resolved(
        &self,
        browser: Browser<'_>,
        client: Option<&Client>,
        params: &Params,
    ) -> Result<Unpacked, AuthorizeError> {
        let objects = RequestObjectContext {
            issuer: browser.issuer.url,
            jwks: self.client_keys.0.as_ref(),
            decryption: browser.issuer.keys.decryption(),
            now: browser.issuer.now,
        };
        resolve(browser.tx, browser.realm, client, params, &objects).await
    }

    /// Starts a login for the SAML authentication request `received` carries to the realm's
    /// SAML `endpoint`; an error page when it is refused.
    pub async fn authorize_saml(
        &self,
        browser: Browser<'_>,
        received: &Received,
        endpoint: &str,
    ) -> LoginResult<Login> {
        match saml::requested(browser, received, endpoint).await? {
            Ok((client, request)) => {
                Box::pin(self.begin(browser, client, request, None, None)).await
            }
            Err(message) => Ok(Login::error(message)),
        }
    }

    /// Starts an IdP-initiated login of the SAML provider whose such logins go by `name`, with
    /// `relay_state` for the provider; an error page without such a provider.
    pub async fn authorize_unsolicited(
        &self,
        browser: Browser<'_>,
        name: &Alias,
        relay_state: Option<String>,
    ) -> LoginResult<Login> {
        match saml::unsolicited_request(browser, name, relay_state).await? {
            Some((client, request)) => {
                Box::pin(self.begin(browser, client, request, None, None)).await
            }
            None => Ok(Login::error(Message::InvalidRequest)),
        }
    }

    /// Starts a login for the authorization request in `params`.
    pub async fn authorize(&self, browser: Browser<'_>, params: &Params) -> LoginResult<Login> {
        Box::pin(self.start(browser, params)).await
    }

    /// The restart cookie carries what the browser sent, never what a pushed request or a
    /// request object resolved to; a pushed request, whose `request_uri` works once, gets none.
    async fn start(&self, browser: Browser<'_>, params: &Params) -> LoginResult<Login> {
        let context = browser.realm.context();
        let client = match params
            .get(param::CLIENT_ID)
            .and_then(|id| ClientIdentifier::parse(id).ok())
        {
            Some(id) => browser.tx.clients().get_by_client_id(context, &id).await?,
            None => None,
        };
        let pushed = params.get(param::REQUEST_URI).is_some();
        let sent = params;
        let Unpacked { params, form } = match self.resolved(browser, client.as_ref(), sent).await {
            Ok(unpacked) => unpacked,
            Err(err) => return Ok(refused(browser, err)),
        };
        let realm_scopes = browser.tx.client_scopes().list(context).await?;
        let hint = client
            .as_ref()
            .and_then(|client| organization_hint(client, realm_scopes.clone(), &params));
        let request = match validate(client.as_ref(), realm_scopes, &params) {
            Ok(request) => request,
            Err(err) => return Ok(refused(browser, err)),
        };
        let Some(client) = client else {
            return Ok(Login::shown(Outcome::Error(Message::InvalidRequest)));
        };
        let request = match with_id_token_hint(request, &client, &params, &browser.issuer) {
            Ok(request) => request,
            Err(err) => return Ok(refused(browser, err)),
        };
        let event = PolicyEvent::Authorize {
            client: &client,
            request: &request,
            pushed,
            form,
        };
        if let Err(error) = enforce(browser.tx, browser.realm, event).await {
            return Ok(refused(browser, policy_refusal(&request, error)));
        }
        let restart = if pushed {
            None
        } else {
            Some(restart_cookie(
                &browser.issuer,
                sent,
                TimeDelta::from_std(browser.realm.tokens.login_timeout).unwrap_or_default(),
            )?)
        };
        Box::pin(self.begin(browser, client, request, hint, restart)).await
    }
}
