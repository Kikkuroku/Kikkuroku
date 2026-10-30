use std::borrow::Cow;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_model::vocabulary::{claim, separator};
use kc_model::{ClaimPath, IdentityProvider, OAuth2ProviderConfig, UserClaims};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::vocabulary::{param, pkce, response_type};
use kc_oidc::{Claims, Issuer};
use serde_json::Value;

use super::token::{self, CodeExchange, RealmClient, TokenEndpoint};
use super::user::about_user;
use super::{IdentityProviderConnector, LoginCallback, LoginStart, TokenRefresh, prompt, refusal};
use crate::error::{BrokerError, BrokerResult};
use crate::http::HttpClient;
use crate::identity::BrokeredIdentity;
use crate::query::with_params;
use crate::tokens::ProviderTokens;

/// The claims an OAuth 2.0 provider's identity is read into, from the paths its configuration
/// names.
const STANDARD_CLAIMS: [&str; 7] = [
    claim::SUBJECT,
    claim::PREFERRED_USERNAME,
    claim::EMAIL,
    claim::EMAIL_VERIFIED,
    claim::NAME,
    claim::GIVEN_NAME,
    claim::FAMILY_NAME,
];

/// OAuth 2.0 providers without OpenID Connect: the authorization code flow, with PKCE when
/// configured, and the user endpoint's answer as the identity.
#[derive(Clone)]
pub struct OAuth2Connector {
    http: Arc<dyn HttpClient>,
}

impl OAuth2Connector {
    pub fn new(http: Arc<dyn HttpClient>) -> Self {
        Self { http }
    }
}

fn config(provider: &IdentityProvider) -> BrokerResult<&OAuth2ProviderConfig> {
    provider.config.oauth2().ok_or_else(|| {
        BrokerError::misconfigured(format!("{} is no OAuth 2.0 provider", provider.alias))
    })
}

fn token_endpoint<'a>(config: &'a OAuth2ProviderConfig, realm: Issuer<'a>) -> TokenEndpoint<'a> {
    TokenEndpoint {
        client: RealmClient {
            client_id: &config.client_id,
            authentication: &config.client_authentication,
            pkce: config.pkce,
        },
        url: &config.endpoints.token,
        realm,
        provider_issuer: None,
        parameters: &config.token_parameters,
    }
}

#[async_trait]
impl IdentityProviderConnector for OAuth2Connector {
    async fn login_request(&self, start: &LoginStart<'_>) -> BrokerResult<AuthorizationResponse> {
        let config = config(start.provider)?;
        let scope = (!config.scopes.is_empty()).then(|| {
            config
                .scopes
                .iter()
                .map(AsRef::as_ref)
                .collect::<Vec<&str>>()
                .join(separator::SPACE_DELIMITED)
        });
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
            (param::STATE, Cow::Borrowed(start.state)),
        ]
        .into_iter()
        .chain(scope.map(|scope| (param::SCOPE, Cow::Owned(scope))))
        .chain(
            prompt(&config.prompt, start.prompt).map(|prompt| (param::PROMPT, Cow::Owned(prompt))),
        )
        .chain(challenge.into_iter().flatten());
        Ok(AuthorizationResponse::Redirect(with_params(
            config.endpoints.authorization.clone(),
            params,
        )))
    }

    async fn identity(&self, callback: &LoginCallback<'_>) -> BrokerResult<BrokeredIdentity> {
        let config = config(callback.provider)?;
        if let Some(refused) = refusal(callback) {
            return Err(refused);
        }
        let code = callback
            .params
            .get(param::CODE)
            .ok_or_else(|| BrokerError::invalid_response("the answer lacks a code"))?;
        let tokens = token::exchange(
            self.http.as_ref(),
            CodeExchange {
                endpoint: token_endpoint(config, callback.realm),
                code,
                redirect_uri: callback.redirect_uri,
                code_verifier: callback.code_verifier,
            },
        )
        .await?;
        let user = about_user(
            self.http.as_ref(),
            &config.endpoints.user,
            &tokens.access_token,
        )
        .await?;
        BrokeredIdentity::from_claims(
            callback.provider.alias.clone(),
            with_standard_claims(user, &config.claims),
        )
        .map(|identity| identity.with_tokens(tokens.kept(callback.realm.now)))
        .ok_or_else(|| BrokerError::invalid_response("the user answer names no subject"))
    }

    async fn refreshed(&self, refresh: &TokenRefresh<'_>) -> BrokerResult<Option<ProviderTokens>> {
        let config = config(refresh.provider)?;
        token::refresh(
            self.http.as_ref(),
            token_endpoint(config, refresh.realm),
            refresh.refresh_token,
        )
        .await
        .map(|tokens| Some(tokens.kept(refresh.realm.now)))
    }
}

impl fmt::Debug for OAuth2Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2Connector").finish_non_exhaustive()
    }
}

/// The value at `path` in `claims`, nested objects followed.
fn at<'a>(claims: &'a Claims, path: &ClaimPath) -> Option<&'a Value> {
    let (first, rest) = path.segments().split_first()?;
    rest.iter().try_fold(claims.get(first)?, |value, segment| {
        value.get(segment.as_str())
    })
}

/// `user` with the standard claims read from where `paths` point: `sub` as text, a number taken
/// as its decimal text, and only the configured names and e-mail.
fn with_standard_claims(user: Claims, paths: &UserClaims) -> Claims {
    let read = |path: Option<&ClaimPath>| path.and_then(|path| at(&user, path)).cloned();
    let subject = read(Some(&paths.subject)).and_then(|subject| match subject {
        Value::String(text) => Some(Value::String(text)),
        Value::Number(number) => Some(Value::String(number.to_string())),
        _ => None,
    });
    let standard = [
        (claim::SUBJECT, subject),
        (claim::PREFERRED_USERNAME, read(paths.username.as_ref())),
        (claim::EMAIL, read(paths.email.as_ref())),
        (claim::EMAIL_VERIFIED, read(paths.email_verified.as_ref())),
        (claim::NAME, read(paths.name.as_ref())),
        (claim::GIVEN_NAME, read(paths.given_name.as_ref())),
        (claim::FAMILY_NAME, read(paths.family_name.as_ref())),
    ];
    let read: Vec<(String, Value)> = standard
        .into_iter()
        .filter_map(|(name, value)| {
            value
                .filter(|value| !value.is_null())
                .map(|value| (name.to_owned(), value))
        })
        .collect();
    user.into_iter()
        .filter(|(name, _)| !STANDARD_CLAIMS.contains(&name.as_str()))
        .chain(read)
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn object(value: Value) -> Claims {
        match value {
            Value::Object(claims) => claims,
            _ => panic!("an object"),
        }
    }

    #[test]
    fn identities_are_read_from_the_configured_paths() {
        let paths = UserClaims {
            subject: "id".parse().unwrap(),
            username: Some("login".parse().unwrap()),
            email: Some("contact.email".parse().unwrap()),
            email_verified: None,
            name: Some("name".parse().unwrap()),
            given_name: None,
            family_name: None,
        };
        let claims = with_standard_claims(
            object(json!({"id": 4242, "login": "max", "name": "Max Power",
                          "contact": {"email": "max@corp.example"}, "email": null,
                          "sub": "spoofed", "company": "corp"})),
            &paths,
        );
        assert_eq!(
            Value::Object(claims.clone()),
            json!({"sub": "4242", "preferred_username": "max", "name": "Max Power",
                   "email": "max@corp.example", "login": "max", "id": 4242,
                   "contact": {"email": "max@corp.example"}, "company": "corp"})
        );
        let identity = BrokeredIdentity::from_claims("corp".parse().unwrap(), claims).unwrap();
        assert_eq!(identity.subject, "4242");
        assert_eq!(identity.first_name.as_deref(), Some("Max"));
        assert!(!identity.email_verified);
    }
}
