use std::time::Duration;

use chrono::{DateTime, TimeDelta};
use kc_crypto::random_token;
use kc_model::{
    AuthenticationSessionId, ClientIdentifier, KeyAlgorithm, Realm, SaturatingTime, Timestamp,
    UserId,
};
use kc_oidc::{Issuer, OAuthError, OAuthResult, Reason, TokenClaims, sign};
use serde::{Deserialize, Serialize};
use url::Url;

use super::kind::ActionKind;
use crate::vocabulary::{action_token, link};

/// What every action token says: issued by the realm (`iss`) for its user `sub` and its client
/// `azp`, valid until `exp`, used at most once (`jti`), and sent from the login `asid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkClaims {
    pub iss: String,
    pub sub: UserId,
    pub azp: ClientIdentifier,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asid: Option<AuthenticationSessionId>,
}

impl LinkClaims {
    /// Claims for a link to `user` that lives for `lifespan`, with a fresh `jti`.
    pub fn new(
        issuer: &Issuer<'_>,
        user: UserId,
        client: ClientIdentifier,
        lifespan: Duration,
    ) -> OAuthResult<Self> {
        let lifespan = TimeDelta::from_std(lifespan).map_err(|_| internal())?;
        Ok(Self {
            iss: issuer.url.to_owned(),
            sub: user,
            azp: client,
            iat: issuer.now.timestamp(),
            exp: issuer.now.saturating_add(lifespan).timestamp(),
            jti: random_token(action_token::ID_BYTES)?.expose().to_owned(),
            asid: None,
        })
    }

    /// Sent from the login `session`.
    #[must_use]
    pub fn from_login(self, session: AuthenticationSessionId) -> Self {
        Self {
            asid: Some(session),
            ..self
        }
    }

    pub fn expires_at(&self) -> Option<Timestamp> {
        DateTime::from_timestamp(self.exp, 0)
    }

    /// Whether the claims are this realm's (`issuer`) and still valid.
    pub fn valid_for(&self, issuer: &Issuer<'_>) -> bool {
        self.iss == issuer.url && self.expires_at().is_some_and(|exp| exp > issuer.now)
    }
}

/// An action token: the [`LinkClaims`] and the claims of its kind `K`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionToken<K> {
    #[serde(flatten)]
    pub link: LinkClaims,
    #[serde(flatten)]
    pub kind: K,
}

impl<K: ActionKind> TokenClaims for ActionToken<K> {
    const TYPE: &'static str = K::TYPE;
}

impl<K: ActionKind> ActionToken<K> {
    /// A token of kind `kind` for `user` and `client`, living as long as the realm lets the kind's
    /// tokens live.
    pub fn new(
        issuer: &Issuer<'_>,
        realm: &Realm,
        user: UserId,
        client: ClientIdentifier,
        kind: K,
    ) -> OAuthResult<Self> {
        Ok(Self {
            link: LinkClaims::new(issuer, user, client, K::lifespan(realm))?,
            kind,
        })
    }

    /// Sent from the login `session`.
    #[must_use]
    pub fn from_login(self, session: AuthenticationSessionId) -> Self {
        Self {
            link: self.link.from_login(session),
            ..self
        }
    }

    /// The token signed with the realm's HS512 key.
    pub fn sign(&self, issuer: &Issuer<'_>) -> OAuthResult<String> {
        signed(self, issuer)
    }

    /// The link that opens the token.
    pub fn url(&self, issuer: &Issuer<'_>) -> OAuthResult<Url> {
        link_url(self, issuer)
    }
}

/// `claims` signed with the realm's HS512 key.
pub(super) fn signed<T: TokenClaims>(claims: &T, issuer: &Issuer<'_>) -> OAuthResult<String> {
    let key = issuer
        .keys
        .signer(KeyAlgorithm::Hs512)
        .ok_or(Reason::NoSigningKey)?;
    sign(claims, key)
}

/// The link to the realm's action endpoint that carries `claims`.
pub(super) fn link_url<T: TokenClaims>(claims: &T, issuer: &Issuer<'_>) -> OAuthResult<Url> {
    let token = signed(claims, issuer)?;
    Url::parse_with_params(&[issuer.url, link::PATH].concat(), [(link::KEY, token)])
        .map_err(|_| internal())
}

fn internal() -> OAuthError {
    Reason::Internal.into()
}
