use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use chrono::TimeDelta;
use kc_crypto::{KeyRing, SigningKey, token_hash};
use kc_model::realm::SignatureAlgorithm;
use kc_model::vocabulary::claim;
use kc_model::{
    AccessTokenFormat, AccessTokenProfile, Client, ClientIdentifier, ClientSession, KeyAlgorithm,
    ProtocolMapper, REDACTED, Realm, Timestamp, TokenTarget,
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
use crate::token::{
    AccessToken, Actor, Authorization, IdToken, RefreshToken, TokenClaims, TokenUse, sign,
    unreserved,
};
use crate::vocabulary::{BEARER, dpop};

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
fn delegate(issuance: &Issuance<'_>) -> Option<Delegate> {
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

    async fn access_claims(&self, issuance: &Issuance<'_>) -> OAuthResult<AccessToken> {
        let subject = issuance.subject;
        let target = match subject
            .client
            .oidc()
            .map(|settings| settings.access_token_format)
        {
            Some(AccessTokenFormat::Lightweight) => TokenTarget::LightweightAccessToken,
            Some(AccessTokenFormat::Full) | None => TokenTarget::AccessToken,
        };
        let (claims, audiences) = issuance
            .registry
            .map_claims(
                issuance.tx,
                issuance.mappers.iter().copied(),
                target,
                subject,
            )
            .await?
            .into_parts();
        let delegate = delegate(issuance);
        let audiences = audiences
            .into_iter()
            .chain(
                delegate
                    .as_ref()
                    .and_then(|delegate| delegate.client.as_ref())
                    .map(ToString::to_string),
            )
            .collect();
        let restriction = issuance.requested_audience;
        let (claims, audiences) = if restriction.is_unrestricted() {
            (claims, audiences)
        } else {
            restricted(claims, restriction.kept(&audiences))
        };
        let compatible = subject.client.oidc().is_some_and(|settings| {
            settings.access_token_profile == AccessTokenProfile::KeycloakCompatible
        });
        Ok(AccessToken {
            iss: self.url.to_owned(),
            aud: audiences,
            exp: self.access_token_expiry(issuance).timestamp(),
            iat: self.now.timestamp(),
            jti: new_jti(),
            client_id: subject.client.client_id.clone(),
            azp: compatible.then(|| subject.client.client_id.clone()),
            typ: compatible.then_some(TokenUse::Bearer),
            sid: subject.session.as_ref().map(|session| session.id),
            scope: issuance.scopes.scope_claim(),
            act: issuance.actor.cloned().or_else(|| {
                subject
                    .session
                    .as_ref()
                    .and_then(|session| session.impersonated_by)
                    .map(|impersonation| Actor {
                        sub: impersonation.actor,
                        client_id: None,
                        act: None,
                    })
            }),
            may_act: delegate.as_ref().map(Delegate::may_act),
            cnf: issuance.confirmation.cloned(),
            authorization: None,
            claims: unreserved(claims, &[]),
        })
    }

    /// An ID token accompanying `access_token` and, from an authorization response, `code`.
    pub async fn id_token(
        &self,
        issuance: &Issuance<'_>,
        nonce: Option<&str>,
        access_token: Option<&str>,
        code: Option<&str>,
    ) -> OAuthResult<Signed<IdToken>> {
        let subject = issuance.subject;
        let key = self.signing_key(issuance)?;
        let (claims, _) = issuance
            .registry
            .map_claims(
                issuance.tx,
                issuance.mappers.iter().copied(),
                TokenTarget::IdToken,
                subject,
            )
            .await?
            .into_parts();
        let hash = |value: &str| token_hash(key.algorithm(), value);
        let claims = IdToken {
            iss: self.url.to_owned(),
            sub: subject.user.id,
            aud: BTreeSet::from([subject.client.client_id.to_string()]),
            exp: self.access_token_expiry(issuance).timestamp(),
            iat: self.now.timestamp(),
            jti: new_jti(),
            azp: subject.client.client_id.clone(),
            sid: subject.session.as_ref().map(|session| session.id),
            nonce: nonce.map(str::to_owned),
            at_hash: access_token.map(hash),
            c_hash: code.map(hash),
            claims: unreserved(claims, &[claim::SUBJECT]),
        };
        signed(claims, key)
    }

    /// A refresh token valid as long as the client session; `scope` and `restriction` are the
    /// original grant's.
    /// A refresh token continuing `family`, or starting one of its own.
    pub fn refresh_token(
        &self,
        issuance: &Issuance<'_>,
        client_session: &ClientSession,
        scope: String,
        restriction: AudienceRestriction,
        family: Option<&str>,
    ) -> OAuthResult<Signed<RefreshToken>> {
        let key = self
            .keys
            .signer(KeyAlgorithm::Hs512)
            .ok_or_else(|| OAuthError::from(Reason::NoSigningKey))?;
        let jti = new_jti();
        let claims = RefreshToken {
            iss: self.url.to_owned(),
            sub: issuance.subject.user.id,
            exp: client_session.expires_at.timestamp(),
            iat: self.now.timestamp(),
            fam: family.map_or_else(|| jti.clone(), str::to_owned),
            jti,
            client_id: issuance.subject.client.client_id.clone(),
            sid: client_session.user_session_id,
            scope,
            restriction,
            cnf: issuance
                .confirmation
                .filter(|_| issuance.subject.client.is_public())
                .cloned(),
        };
        signed(claims, key)
    }

    /// The response for `access_token` and optional companions.
    pub fn response(
        &self,
        access_token: Signed<AccessToken>,
        refresh_token: Option<Signed<RefreshToken>>,
        id_token: Option<Signed<IdToken>>,
    ) -> TokenResponse {
        let seconds_left = |exp: i64| exp.saturating_sub(self.now.timestamp()).max(0);
        TokenResponse {
            expires_in: seconds_left(access_token.claims.exp),
            scope: access_token.claims.scope,
            token_type: if access_token
                .claims
                .cnf
                .as_ref()
                .is_some_and(|cnf| cnf.jkt.is_some())
            {
                dpop::TOKEN_TYPE
            } else {
                BEARER
            },
            access_token: access_token.token,
            refresh_expires_in: refresh_token
                .as_ref()
                .map(|token| seconds_left(token.claims.exp)),
            refresh_token: refresh_token.map(|token| token.token),
            id_token: id_token.map(|token| token.token),
            issued_token_type: None,
        }
    }

    fn access_token_expiry(&self, issuance: &Issuance<'_>) -> Timestamp {
        let lifespan = access_token_lifespan(issuance.realm, &issuance.subject.client);
        let expiry = TimeDelta::from_std(lifespan)
            .ok()
            .and_then(|lifespan| self.now.checked_add_signed(lifespan))
            .unwrap_or(self.now);
        issuance
            .client_session
            .map_or(expiry, |session| expiry.min(session.expires_at))
    }

    fn signing_key(&self, issuance: &Issuance<'_>) -> OAuthResult<&SigningKey> {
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

/// How long `client`'s access tokens last: its own lifespan, else the realm's.
pub(crate) fn access_token_lifespan(realm: &Realm, client: &Client) -> Duration {
    client
        .oidc()
        .and_then(|settings| settings.access_token_lifespan)
        .unwrap_or(realm.tokens.access_token_lifespan)
}

/// `claims` with the client roles of the `kept` audiences only.
fn restricted(claims: Claims, kept: BTreeSet<String>) -> (Claims, BTreeSet<String>) {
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
