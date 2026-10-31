//! What the realm encrypts for clients, for the keys they publish (OpenID Connect Core section
//! 10.2): ID tokens signed, then encrypted, and user info.

use kc_crypto::{EncryptionKey, JweHeader, encrypt};
use kc_model::{Client, JweAlgorithms};
use serde_json::Value;

use crate::claims::Claims;
use crate::client_auth::{JwksResolver, picked_client_key};
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::issue::TokenResponse;
use crate::vocabulary::exchanged_token_type;
use crate::vocabulary::jwe::NESTED_JWT;

/// A userinfo response: the claims as JSON, or encrypted for the client.
#[derive(Debug, Clone, PartialEq)]
pub enum UserInfoResponse {
    Json(Claims),
    /// A JWE of the JSON claims (`application/jwt`).
    Encrypted(String),
}

/// `response` with its ID tokens encrypted for `client` when it asks for encrypted ID tokens:
/// the `id_token`, and the `access_token` of token exchange when it is an ID token.
pub async fn token_response_for(
    client: &Client,
    response: TokenResponse,
    jwks: &dyn JwksResolver,
) -> OAuthResult<TokenResponse> {
    let Some(algorithms) = client
        .oidc()
        .and_then(|settings| settings.encryption.id_token)
    else {
        return Ok(response);
    };
    let id_token = match response.id_token {
        Some(token) => Some(nested(client, algorithms, &token, jwks).await?),
        None => None,
    };
    let access_token = if response.issued_token_type == Some(exchanged_token_type::ID_TOKEN) {
        nested(client, algorithms, &response.access_token, jwks).await?
    } else {
        response.access_token
    };
    Ok(TokenResponse {
        access_token,
        id_token,
        ..response
    })
}

/// `claims` as `client` asks for them: encrypted when it asks for encrypted user info.
pub async fn userinfo_response_for(
    client: &Client,
    claims: Claims,
    jwks: &dyn JwksResolver,
) -> OAuthResult<UserInfoResponse> {
    match client
        .oidc()
        .and_then(|settings| settings.encryption.userinfo)
    {
        Some(algorithms) => {
            let json = Value::Object(claims).to_string();
            encrypted(client, algorithms, json.as_bytes(), None, jwks)
                .await
                .map(UserInfoResponse::Encrypted)
        }
        None => Ok(UserInfoResponse::Json(claims)),
    }
}

/// The signed JWT `token` encrypted for `client`.
async fn nested(
    client: &Client,
    algorithms: JweAlgorithms,
    token: &str,
    jwks: &dyn JwksResolver,
) -> OAuthResult<String> {
    encrypted(client, algorithms, token.as_bytes(), Some(NESTED_JWT), jwks).await
}

async fn encrypted(
    client: &Client,
    algorithms: JweAlgorithms,
    plaintext: &[u8],
    cty: Option<&str>,
    jwks: &dyn JwksResolver,
) -> OAuthResult<String> {
    let recipient = recipient(client, algorithms, jwks).await?;
    let header = JweHeader::new(algorithms.key_management, algorithms.content, &recipient);
    let header = match cty {
        Some(cty) => header.with_cty(cty),
        None => header,
    };
    encrypt(&header, plaintext, &recipient).map_err(|_| OAuthError::from(Reason::Internal))
}

/// The client's key for `algorithms`, from its encryption keys or those of its
/// authentication.
async fn recipient(
    client: &Client,
    algorithms: JweAlgorithms,
    jwks: &dyn JwksResolver,
) -> OAuthResult<EncryptionKey> {
    let missing = || OAuthError::from(Reason::NoClientEncryptionKey);
    let source = client.encryption_keys().ok_or_else(missing)?;
    let jwk = picked_client_key(source, jwks, |keys| {
        keys.encryption_key(algorithms.key_management).cloned()
    })
    .await
    .map_err(|_| missing())?;
    EncryptionKey::from_jwk(&jwk).map_err(|_| missing())
}
