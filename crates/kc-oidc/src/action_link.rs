use kc_model::KeyAlgorithm;
use url::Url;

use crate::error::{OAuthError, OAuthResult, Reason};
use crate::issue::Issuer;
use crate::token::{TokenClaims, sign};
use crate::vocabulary::action_link;

/// `claims` signed with the realm's HS512 key, which only the realm itself verifies.
pub fn signed_for_realm<T: TokenClaims>(claims: &T, issuer: &Issuer<'_>) -> OAuthResult<String> {
    let key = issuer
        .keys
        .signer(KeyAlgorithm::Hs512)
        .ok_or(Reason::NoSigningKey)?;
    sign(claims, key)
}

/// The link to the realm's action endpoint that carries `claims`.
pub fn link_url<T: TokenClaims>(claims: &T, issuer: &Issuer<'_>) -> OAuthResult<Url> {
    let token = signed_for_realm(claims, issuer)?;
    Url::parse_with_params(
        &[issuer.url, action_link::PATH].concat(),
        [(action_link::KEY, token)],
    )
    .map_err(|_| OAuthError::from(Reason::Internal))
}
