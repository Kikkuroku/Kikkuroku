use kc_crypto::{JwsHeader, KeyRing, SigningKey, UnverifiedJws};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::{OAuthError, OAuthResult, Reason};

/// A kind of JWT this server issues, told apart by its `typ` header (RFC 8725 section 3.11).
pub trait TokenClaims: Serialize + DeserializeOwned {
    const TYPE: &'static str;
}

pub fn sign<T: TokenClaims>(claims: &T, key: &SigningKey) -> OAuthResult<String> {
    let payload = serde_json::to_vec(claims).map_err(|err| {
        tracing::error!(error = %err, "token serialization failed");
        OAuthError::from(Reason::Internal)
    })?;
    Ok(kc_crypto::sign(
        &JwsHeader::for_key(key).with_typ(T::TYPE),
        &payload,
        key,
    )?)
}

/// The claims of `token` if it is a `T` signed by one of `keys`. Expiry and issuer are the
/// caller's to check.
pub fn verify<T: TokenClaims>(token: &str, keys: &KeyRing) -> OAuthResult<T> {
    let invalid = || OAuthError::from(Reason::InvalidToken);
    let jws = UnverifiedJws::parse(token).map_err(|_| invalid())?;
    if jws.header().typ.as_deref() != Some(T::TYPE) {
        return Err(invalid());
    }
    let key = jws
        .header()
        .kid
        .as_deref()
        .and_then(|kid| keys.verifier(kid))
        .ok_or_else(invalid)?;
    let payload = jws.verify(key).map_err(|_| invalid())?;
    serde_json::from_slice(&payload).map_err(|_| invalid())
}
