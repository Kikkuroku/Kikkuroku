mod endpoints;
mod id_token;
mod logout_token;
mod signed;
mod userinfo;

use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_crypto::JwkSet;
use kc_model::vocabulary::{scope, separator};
use kc_model::{IdentityProvider, OidcProviderConfig, ProviderLogout, ProviderResponseMode};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::client_auth::JwksResolver;
use kc_oidc::grant::ProviderKeys;
use kc_oidc::vocabulary::{grant_assertion, param, pkce, response_mode, response_type};
use kc_oidc::{Issuer, OAuthError, OAuthResult, Reason};
use url::Url;

use self::endpoints::{Discovered, Endpoints};
use self::id_token::Expected;
use super::token::{self, CodeExchange, RealmClient, TokenEndpoint};
use super::{
    IdentityProviderConnector, LoginCallback, LoginStart, LogoutNotice, LogoutStart, TokenRefresh,
    VerifiedLogout, prompt, refusal,
};
use crate::error::{BrokerError, BrokerResult};
use crate::http::HttpClient;
use crate::identity::BrokeredIdentity;
use crate::query::with_params;
use crate::tokens::ProviderTokens;

/// OpenID Connect providers: the authorization code flow with PKCE and a nonce, a verified ID
/// token, optionally the userinfo endpoint. Discovery documents are cached; provider keys come
/// from the [`JwksResolver`], also for the assertions the JWT bearer grant verifies.
#[derive(Clone)]
pub struct OidcConnector {
    http: Arc<dyn HttpClient>,
    jwks: Arc<dyn JwksResolver>,
    discovered: Discovered,
}

impl OidcConnector {
    pub fn new(http: Arc<dyn HttpClient>, jwks: Arc<dyn JwksResolver>) -> Self {
        Self {
            http,
            jwks,
            discovered: Discovered::default(),
        }
    }
}

fn config(provider: &IdentityProvider) -> BrokerResult<&OidcProviderConfig> {
    provider.config.oidc().ok_or_else(|| {
        BrokerError::misconfigured(format!("{} is no OpenID Connect provider", provider.alias))
    })
}

fn token_endpoint<'a>(
    config: &'a OidcProviderConfig,
    endpoints: &'a Endpoints,
    realm: Issuer<'a>,
) -> TokenEndpoint<'a> {
    TokenEndpoint {
        client: RealmClient {
            client_id: &config.client_id,
            authentication: &config.client_authentication,
            pkce: config.pkce,
        },
        url: &endpoints.token,
        realm,
        provider_issuer: Some(&config.issuer),
        parameters: &config.token_parameters,
    }
}

/// `openid` and the configured scopes.
fn scope(config: &OidcProviderConfig) -> String {
    [scope::OPENID]
        .into_iter()
        .chain(
            config
                .scopes
                .iter()
                .map(AsRef::as_ref)
                .filter(|name| *name != scope::OPENID),
        )
        .collect::<Vec<_>>()
        .join(separator::SPACE_DELIMITED)
}

#[async_trait]
impl IdentityProviderConnector for OidcConnector {
    async fn login_request(&self, start: &LoginStart<'_>) -> BrokerResult<AuthorizationResponse> {
        let config = config(start.provider)?;
        let endpoints = self
            .discovered
            .endpoints(self.http.as_ref(), config)
            .await?;
        let challenge = config.pkce.then_some([
            (param::CODE_CHALLENGE, Cow::Borrowed(start.code_challenge)),
            (param::CODE_CHALLENGE_METHOD, Cow::Borrowed(pkce::S256)),
        ]);
        let params = [
            (param::RESPONSE_TYPE, Cow::Borrowed(response_type::CODE)),
            (param::CLIENT_ID, Cow::Borrowed(config.client_id.as_str())),
            (
                param::REDIRECT_URI,
                Cow::Borrowed(start.redirect_uri.as_str()),
            ),
            (param::SCOPE, Cow::Owned(scope(config))),
            (param::STATE, Cow::Borrowed(start.state)),
            (param::NONCE, Cow::Borrowed(start.nonce)),
        ]
        .into_iter()
        .chain(
            (config.response_mode == ProviderResponseMode::FormPost).then_some((
                param::RESPONSE_MODE,
                Cow::Borrowed(response_mode::FORM_POST),
            )),
        )
        .chain(challenge.into_iter().flatten())
        .chain(
            prompt(&config.prompt, start.prompt).map(|prompt| (param::PROMPT, Cow::Owned(prompt))),
        )
        .chain(
            start
                .max_age
                .map(|age| (param::MAX_AGE, Cow::Owned(age.as_secs().to_string()))),
        )
        .chain(
            start
                .login_hint
                .map(|hint| (param::LOGIN_HINT, Cow::Borrowed(hint))),
        );
        Ok(AuthorizationResponse::Redirect(with_params(
            endpoints.authorization.clone(),
            params,
        )))
    }

    async fn identity(&self, callback: &LoginCallback<'_>) -> BrokerResult<BrokeredIdentity> {
        let config = config(callback.provider)?;
        let params = callback.params;
        if let Some(refused) = refusal(callback) {
            return Err(refused);
        }
        let endpoints = self
            .discovered
            .endpoints(self.http.as_ref(), config)
            .await?;
        match params.get(param::ISSUER) {
            Some(issuer) if issuer != config.issuer => {
                return Err(BrokerError::invalid_response(
                    "the answer comes from another issuer",
                ));
            }
            None if endpoints.issuer_parameter => {
                return Err(BrokerError::invalid_response("the answer lacks `iss`"));
            }
            _ => {}
        }
        let code = params
            .get(param::CODE)
            .ok_or_else(|| BrokerError::invalid_response("the answer lacks a code"))?;
        let tokens = token::exchange(
            self.http.as_ref(),
            CodeExchange {
                endpoint: token_endpoint(config, &endpoints, callback.realm),
                code,
                redirect_uri: callback.redirect_uri,
                code_verifier: callback.code_verifier,
            },
        )
        .await?;
        let id_token = tokens
            .id_token
            .as_deref()
            .ok_or_else(|| BrokerError::invalid_response("the token response lacks an ID token"))?;
        let claims = id_token::verify(
            self.jwks.as_ref(),
            &endpoints.jwks,
            id_token,
            Expected {
                issuer: &config.issuer,
                client_id: config.client_id.as_str(),
                nonce: callback.nonce,
                access_token: &tokens.access_token,
                now: callback.realm.now,
                clock_skew: config.clock_skew,
            },
        )
        .await?;
        let claims = match (&endpoints.userinfo, config.userinfo) {
            (Some(url), true) => {
                userinfo::with_userinfo(self.http.as_ref(), url, &tokens.access_token, claims)
                    .await?
            }
            _ => claims,
        };
        BrokeredIdentity::from_claims(callback.provider.alias.clone(), claims)
            .map(|identity| identity.with_tokens(tokens.kept(callback.realm.now)))
            .ok_or_else(|| BrokerError::invalid_response("the identity has no subject"))
    }

    async fn refreshed(&self, refresh: &TokenRefresh<'_>) -> BrokerResult<Option<ProviderTokens>> {
        let config = config(refresh.provider)?;
        let endpoints = self
            .discovered
            .endpoints(self.http.as_ref(), config)
            .await?;
        token::refresh(
            self.http.as_ref(),
            token_endpoint(config, &endpoints, refresh.realm),
            refresh.refresh_token,
        )
        .await
        .map(|tokens| Some(tokens.kept(refresh.realm.now)))
    }

    /// The provider's end-session endpoint with the realm's client id, where to come back and
    /// the `state`; `None` without one, or unless the provider logs browsers out.
    async fn logout_request(
        &self,
        logout: &LogoutStart<'_>,
    ) -> BrokerResult<Option<AuthorizationResponse>> {
        let config = config(logout.provider)?;
        if config.logout != ProviderLogout::Browser {
            return Ok(None);
        }
        let endpoints = self
            .discovered
            .endpoints(self.http.as_ref(), config)
            .await?;
        Ok(endpoints.end_session.clone().map(|end_session| {
            AuthorizationResponse::Redirect(with_params(
                end_session,
                [
                    (param::CLIENT_ID, config.client_id.as_str()),
                    (
                        param::POST_LOGOUT_REDIRECT_URI,
                        logout.redirect_uri.as_str(),
                    ),
                    (param::STATE, logout.state),
                ],
            ))
        }))
    }

    async fn logged_out(&self, notice: &LogoutNotice<'_>) -> BrokerResult<VerifiedLogout> {
        let config = config(notice.provider)?;
        let endpoints = self
            .discovered
            .endpoints(self.http.as_ref(), config)
            .await?;
        logout_token::verify(
            self.jwks.as_ref(),
            &endpoints.jwks,
            notice.token,
            logout_token::Expected {
                issuer: &config.issuer,
                client_id: config.client_id.as_str(),
                now: notice.now,
                clock_skew: config.clock_skew,
            },
        )
        .await
    }
}

impl OidcConnector {
    /// Where the provider publishes its keys: the configured or the discovered JWK Set URL.
    async fn jwks_url(&self, provider: &IdentityProvider) -> OAuthResult<Url> {
        let unavailable = |_: BrokerError| {
            OAuthError::from(Reason::InvalidGrantAssertion(
                grant_assertion::KEYS_UNAVAILABLE,
            ))
        };
        let config = config(provider).map_err(unavailable)?;
        self.discovered
            .endpoints(self.http.as_ref(), config)
            .await
            .map(|endpoints| endpoints.jwks.clone())
            .map_err(unavailable)
    }
}

/// The keys at the provider's JWK Set URL, for the assertions it issues.
#[async_trait]
impl ProviderKeys for OidcConnector {
    async fn resolve(&self, provider: &IdentityProvider) -> OAuthResult<JwkSet> {
        self.jwks.resolve(&self.jwks_url(provider).await?).await
    }

    async fn refresh(&self, provider: &IdentityProvider) -> OAuthResult<JwkSet> {
        self.jwks.refresh(&self.jwks_url(provider).await?).await
    }
}

impl fmt::Debug for OidcConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcConnector").finish_non_exhaustive()
    }
}
