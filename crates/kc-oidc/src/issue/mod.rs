mod claims;
mod tokens;

pub(crate) use self::claims::access_token_target;

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use chrono::TimeDelta;
use kc_crypto::{KeyRing, SigningKey};
use kc_model::realm::SignatureAlgorithm;
use kc_model::vocabulary::claim;
use kc_model::{
    Client, ClientIdentifier, ClientSession, ProtocolMapper, REDACTED, Realm, Timestamp,
};
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

use crate::binding::Confirmation;
use kc_storage::TenantTransaction;

use crate::claims::{Claims, MapperRegistry, TokenSubject};
use crate::delegation::Delegate;
use crate::error::{OAuthError, OAuthResult, Reason};
use crate::restriction::AudienceRestriction;
use crate::scope::GrantedScopes;
use crate::token::{AccessToken, Actor, Authorization, TokenClaims, sign};

/// Signs the tokens of one response: the issuer identifier, the realm's keys and the time.
#[derive(Debug, Clone, Copy)]
pub struct Issuer<'a> {
    pub url: &'a str,
    pub keys: &'a KeyRing,
    pub now: Timestamp,
}

/// What a set of tokens is issued for.
#[derive(Debug, Clone, Copy)]
pub struct Issuance<'a> {
    /// Reads the realm's own mappers.
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    pub subject: &'a TokenSubject,
    pub scopes: &'a GrantedScopes,
    pub client_session: Option<&'a ClientSession>,
    pub mappers: &'a [&'a ProtocolMapper],
    pub registry: &'a MapperRegistry,
    /// The clients a token exchange and the resources a grant asked for, which access tokens
    /// keep to.
    pub requested_audience: &'a AudienceRestriction,
    /// The DPoP key the request proved possession of: access tokens are bound to it, and so
    /// are the refresh tokens of public clients.
    pub confirmation: Option<&'a Confirmation>,
    /// Who acts for the subject in a delegation's access token; impersonation sessions name
    /// their actor themselves.
    pub actor: Option<&'a Actor>,
}

/// The delegate the client session keeps, while the token is issued for a delegation scope.
pub(super) fn delegate(issuance: &Issuance<'_>) -> Option<Delegate> {
    issuance
        .scopes
        .scopes()
        .iter()
        .any(|scope| scope.parameter.delegates())
        .then_some(issuance.client_session)
        .flatten()
        .and_then(|client_session| Delegate::of(&client_session.notes))
}

/// A signed token with its claims. `Debug` redacts the token.
#[derive(Clone, PartialEq, Eq)]
pub struct Signed<T> {
    pub token: String,
    pub claims: T,
}

impl<T: fmt::Debug> fmt::Debug for Signed<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signed")
            .field("token", &REDACTED)
            .field("claims", &self.claims)
            .finish()
    }
}

/// The tokens of a successful token response (RFC 6749 section 5.1). `Debug` redacts the
/// tokens.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_expires_in: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub scope: String,
    /// The type of the issued token, for token exchange (RFC 8693 section 2.2.1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<&'static str>,
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = |token: Option<&String>| token.map(|_| REDACTED);
        f.debug_struct("TokenResponse")
            .field("access_token", &REDACTED)
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("refresh_token", &redacted(self.refresh_token.as_ref()))
            .field("refresh_expires_in", &self.refresh_expires_in)
            .field("id_token", &redacted(self.id_token.as_ref()))
            .field("scope", &self.scope)
            .field("issued_token_type", &self.issued_token_type)
            .finish()
    }
}

/// How long `client`'s access tokens last: its own lifespan, else the realm's.
pub(crate) fn access_token_lifespan(realm: &Realm, client: &Client) -> Duration {
    client
        .oidc()
        .and_then(|settings| settings.access_token_lifespan)
        .unwrap_or(realm.tokens.access_token_lifespan)
}

/// `claims` with the client roles of the `kept` audiences only.
pub(super) fn restricted(claims: Claims, kept: BTreeSet<String>) -> (Claims, BTreeSet<String>) {
    let claims = claims
        .into_iter()
        .map(|(name, value)| match (name.as_str(), value) {
            (claim::RESOURCE_ACCESS, Value::Object(roles)) => {
                let roles = roles
                    .into_iter()
                    .filter(|(client_id, _)| kept.contains(client_id))
                    .collect();
                (name, Value::Object(roles))
            }
            (_, value) => (name, value),
        })
        .collect();
    (claims, kept)
}

pub(crate) fn signed<T: TokenClaims>(claims: T, key: &SigningKey) -> OAuthResult<Signed<T>> {
    sign(&claims, key).map(|token| Signed { token, claims })
}

pub(crate) fn new_jti() -> String {
    Uuid::now_v7().to_string()
}

impl Issuer<'_> {
    pub async fn access_token(&self, issuance: &Issuance<'_>) -> OAuthResult<Signed<AccessToken>> {
        signed(
            self.access_claims(issuance).await?,
            self.signing_key(issuance)?,
        )
    }

    /// A requesting party token: an access token for `server` too, naming the permissions it
    /// granted.
    pub async fn requesting_party_token(
        &self,
        issuance: &Issuance<'_>,
        server: &ClientIdentifier,
        authorization: Authorization,
    ) -> OAuthResult<Signed<AccessToken>> {
        let claims = self.access_claims(issuance).await?;
        let claims = AccessToken {
            aud: claims.aud.into_iter().chain([server.to_string()]).collect(),
            authorization: Some(authorization),
            ..claims
        };
        signed(claims, self.signing_key(issuance)?)
    }

    pub(super) fn access_token_expiry(&self, issuance: &Issuance<'_>) -> Timestamp {
        let lifespan = access_token_lifespan(issuance.realm, &issuance.subject.client);
        let expiry = TimeDelta::from_std(lifespan)
            .ok()
            .and_then(|lifespan| self.now.checked_add_signed(lifespan))
            .unwrap_or(self.now);
        issuance
            .client_session
            .map_or(expiry, |session| expiry.min(session.expires_at))
    }

    pub(super) fn signing_key(&self, issuance: &Issuance<'_>) -> OAuthResult<&SigningKey> {
        self.client_signing_key(issuance.realm, &issuance.subject.client)
    }

    /// The key for the client's signature algorithm, else the realm's.
    pub(crate) fn client_signing_key(
        &self,
        realm: &Realm,
        client: &Client,
    ) -> OAuthResult<&SigningKey> {
        let algorithm: SignatureAlgorithm = client
            .oidc()
            .and_then(|settings| settings.signature_algorithm)
            .unwrap_or(realm.tokens.signature_algorithm);
        self.keys
            .signer(algorithm.into())
            .ok_or_else(|| OAuthError::from(Reason::NoSigningKey))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCESS: &str = "access-token-value";
    const REFRESH: &str = "refresh-token-value";
    const ID: &str = "id-token-value";

    #[test]
    fn debug_redacts_tokens() {
        let response = TokenResponse {
            access_token: ACCESS.to_owned(),
            token_type: "Bearer",
            expires_in: 300,
            refresh_token: Some(REFRESH.to_owned()),
            refresh_expires_in: Some(1800),
            id_token: Some(ID.to_owned()),
            scope: "openid".to_owned(),
            issued_token_type: None,
        };
        let signed = Signed {
            token: ACCESS.to_owned(),
            claims: (),
        };
        for shown in [format!("{response:?}"), format!("{signed:?}")] {
            assert!(
                [ACCESS, REFRESH, ID]
                    .iter()
                    .all(|token| !shown.contains(token)),
                "{shown}"
            );
        }
    }
}
