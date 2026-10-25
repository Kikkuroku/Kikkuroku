use chrono::TimeDelta;
use kc_crypto::{JwsHeader, SigningKey, base64url, pkcs8_from_pem, random_bytes};
use kc_model::vocabulary::grant_type;
use kc_model::{
    ClientIdentifier, KeyAlgorithm, ProviderClientAuthentication, Secret, TokenParameters,
};
use kc_oidc::Issuer;
use kc_oidc::vocabulary::{JWT_BEARER_ASSERTION, param};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{BrokerError, BrokerResult};
use crate::http::{HttpClient, HttpRequest, basic};
use crate::vocabulary::{SERVER_ERROR_STATUS, assertion};

/// The members of a token response (RFC 6749 section 5.1) the broker uses.
#[derive(Deserialize)]
pub(super) struct TokenResponse {
    pub(super) access_token: Secret,
    /// Only from OpenID Providers.
    #[serde(default)]
    pub(super) id_token: Option<String>,
}

/// Who the realm is at the provider's token endpoint.
#[derive(Debug, Clone, Copy)]
pub(super) struct RealmClient<'a> {
    pub(super) client_id: &'a ClientIdentifier,
    pub(super) authentication: &'a ProviderClientAuthentication,
    /// Whether the login sent a PKCE challenge, so the verifier goes along.
    pub(super) pkce: bool,
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

/// What redeeming an authorization code needs.
#[derive(Debug, Clone, Copy)]
pub(super) struct CodeExchange<'a> {
    pub(super) client: RealmClient<'a>,
    pub(super) token_endpoint: &'a Url,
    pub(super) code: &'a str,
    pub(super) redirect_uri: &'a Url,
    pub(super) code_verifier: &'a Secret,
    pub(super) realm: Issuer<'a>,
    /// The provider's issuer, the audience of signed client secrets; OAuth 2.0 providers
    /// have none.
    pub(super) provider_issuer: Option<&'a str>,
    /// The provider's extra parameters.
    pub(super) parameters: &'a TokenParameters,
}

/// Redeems the code at the token endpoint, authenticated as configured.
pub(super) async fn exchange(
    http: &dyn HttpClient,
    exchange: CodeExchange<'_>,
) -> BrokerResult<TokenResponse> {
    let form = [
        (param::GRANT_TYPE, grant_type::AUTHORIZATION_CODE.to_owned()),
        (param::CODE, exchange.code.to_owned()),
        (param::REDIRECT_URI, exchange.redirect_uri.to_string()),
    ]
    .into_iter()
    .chain(exchange.client.pkce.then(|| {
        (
            param::CODE_VERIFIER,
            exchange.code_verifier.expose().to_owned(),
        )
    }))
    .chain(
        exchange
            .parameters
            .iter()
            .map(|(name, value)| (name, value.to_owned())),
    )
    .map(|(name, value)| (name.to_owned(), value))
    .collect();
    let (authorization, form) = authenticated(exchange, form)?;
    let response = http
        .send(HttpRequest::PostForm {
            url: exchange.token_endpoint.clone(),
            authorization,
            form,
        })
        .await?;
    if response.is_success() {
        serde_json::from_slice(&response.body)
            .map_err(|err| BrokerError::invalid_response(format!("invalid token response: {err}")))
    } else if response.status >= SERVER_ERROR_STATUS {
        Err(BrokerError::unavailable(format!(
            "the token endpoint answered {}",
            response.status
        )))
    } else {
        let error = serde_json::from_slice::<ErrorResponse>(&response.body).map_or_else(
            |_| format!("status {}", response.status),
            |error| {
                format!(
                    "{} ({})",
                    error.error,
                    error.error_description.unwrap_or_default()
                )
            },
        );
        Err(BrokerError::invalid_response(format!(
            "the token endpoint refused the code: {error}"
        )))
    }
}

type Form = Vec<(String, String)>;

/// The `Authorization` header and form that authenticate the realm as the provider's client.
fn authenticated(exchange: CodeExchange<'_>, form: Form) -> BrokerResult<(Option<Secret>, Form)> {
    let client_id = exchange.client.client_id;
    let with = |extra: Vec<(&str, String)>| -> Form {
        form.iter()
            .cloned()
            .chain(
                extra
                    .into_iter()
                    .map(|(name, value)| (name.to_owned(), value)),
            )
            .collect()
    };
    match exchange.client.authentication {
        ProviderClientAuthentication::ClientSecretBasic { secret } => {
            Ok((Some(basic(client_id, secret)), form))
        }
        ProviderClientAuthentication::ClientSecretPost { secret } => Ok((
            None,
            with(vec![
                (param::CLIENT_ID, client_id.to_string()),
                (param::CLIENT_SECRET, secret.expose().to_owned()),
            ]),
        )),
        ProviderClientAuthentication::SignedClientSecret {
            issuer,
            key_id,
            private_key,
        } => Ok((
            None,
            with(vec![
                (param::CLIENT_ID, client_id.to_string()),
                (
                    param::CLIENT_SECRET,
                    signed_client_secret(exchange, issuer, key_id, private_key)?,
                ),
            ]),
        )),
        ProviderClientAuthentication::PrivateKeyJwt { algorithm } => {
            let assertion = client_assertion(exchange, KeyAlgorithm::from(*algorithm))?;
            Ok((
                None,
                with(vec![
                    (param::CLIENT_ID, client_id.to_string()),
                    (
                        param::CLIENT_ASSERTION_TYPE,
                        JWT_BEARER_ASSERTION.to_owned(),
                    ),
                    (param::CLIENT_ASSERTION, assertion),
                ]),
            ))
        }
    }
}

/// RFC 7523 section 3: issued by and about the client, for the token endpoint.
#[derive(Serialize)]
struct ClientAssertion<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    jti: String,
    iat: i64,
    exp: i64,
}

/// A client secret signed as Sign in with Apple wants it.
#[derive(Serialize)]
struct SignedSecret<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    iat: i64,
    exp: i64,
}

fn signed_client_secret(
    exchange: CodeExchange<'_>,
    issuer: &str,
    key_id: &str,
    private_key: &Secret,
) -> BrokerResult<String> {
    let audience = exchange.provider_issuer.ok_or_else(|| {
        BrokerError::misconfigured("signed client secrets are for providers with an issuer")
    })?;
    let key = pkcs8_from_pem(private_key.expose())
        .and_then(|der| SigningKey::imported(key_id, KeyAlgorithm::Es256, &der))
        .map_err(|err| BrokerError::misconfigured(format!("the client secret key: {err}")))?;
    let now = exchange.realm.now;
    let claims = SignedSecret {
        iss: issuer,
        sub: exchange.client.client_id.as_str(),
        aud: audience,
        iat: now.timestamp(),
        exp: (now + TimeDelta::seconds(assertion::LIFESPAN_SECS)).timestamp(),
    };
    let payload = serde_json::to_vec(&claims).map_err(BrokerError::internal)?;
    Ok(kc_crypto::sign(&JwsHeader::for_key(&key), &payload, &key)?)
}

fn client_assertion(exchange: CodeExchange<'_>, algorithm: KeyAlgorithm) -> BrokerResult<String> {
    let key = exchange.realm.keys.signer(algorithm).ok_or_else(|| {
        BrokerError::misconfigured(format!(
            "the realm has no active {algorithm:?} key for client assertions"
        ))
    })?;
    let now = exchange.realm.now;
    let client_id = exchange.client.client_id.as_str();
    let claims = ClientAssertion {
        iss: client_id,
        sub: client_id,
        aud: exchange.token_endpoint.as_str(),
        jti: base64url(&random_bytes(assertion::JWT_ID_BYTES)?),
        iat: now.timestamp(),
        exp: (now + TimeDelta::seconds(assertion::LIFESPAN_SECS)).timestamp(),
    };
    let payload = serde_json::to_vec(&claims).map_err(BrokerError::internal)?;
    Ok(kc_crypto::sign(&JwsHeader::for_key(key), &payload, key)?)
}
