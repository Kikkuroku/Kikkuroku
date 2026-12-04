use chrono::{DateTime, TimeDelta};
use kc_model::{KeyAlgorithm, SaturatingTime, Timestamp};
use kc_oidc::{Issuer, OAuthResult, Params, Reason, TokenClaims, sign, verify};
use serde::{Deserialize, Serialize};

use crate::vocabulary::RESTART_TOKEN_TYPE;

/// The restart cookie: the authorization request's parameters as the browser sent them,
/// signed but readable, so a login whose session expired can start over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestartToken {
    pub iss: String,
    pub exp: i64,
    pub params: Params,
}

impl TokenClaims for RestartToken {
    const TYPE: &'static str = RESTART_TOKEN_TYPE;
}

/// The cookie value for `params`, valid for `lifespan`.
pub(crate) fn restart_cookie(
    issuer: &Issuer<'_>,
    params: &Params,
    lifespan: TimeDelta,
) -> OAuthResult<(String, Timestamp)> {
    let key = issuer
        .keys
        .signer(KeyAlgorithm::Hs512)
        .ok_or(Reason::NoSigningKey)?;
    let expires_at = issuer.now.saturating_add(lifespan);
    sign(
        &RestartToken {
            iss: issuer.url.to_owned(),
            exp: expires_at.timestamp(),
            params: params.clone(),
        },
        key,
    )
    .map(|value| (value, expires_at))
}

/// The parameters a valid restart cookie carries.
pub(crate) fn restart_params(issuer: &Issuer<'_>, cookie: Option<&str>) -> Option<Params> {
    let token = verify::<RestartToken>(cookie?, issuer.keys).ok()?;
    let unexpired = DateTime::from_timestamp(token.exp, 0).is_some_and(|exp| exp > issuer.now);
    (token.iss == issuer.url && unexpired).then_some(token.params)
}
