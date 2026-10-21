use chrono::DateTime;
use kc_model::{KeyAlgorithm, Realm, User, UserId, UserSession, UserSessionId};
use kc_oidc::{Issuer, OAuthResult, Reason, TokenClaims, sign, verify};
use kc_storage::TenantTransaction;
use serde::{Deserialize, Serialize};

use crate::vocabulary::IDENTITY_TOKEN_TYPE;

/// The single sign-on cookie: a token naming the user session, signed with the realm's HS512
/// key and valid as long as the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityToken {
    pub iss: String,
    pub sub: UserId,
    pub sid: UserSessionId,
    pub iat: i64,
    pub exp: i64,
}

impl TokenClaims for IdentityToken {
    const TYPE: &'static str = IDENTITY_TOKEN_TYPE;
}

/// The cookie value for `session`.
pub fn identity_cookie(issuer: &Issuer<'_>, session: &UserSession) -> OAuthResult<String> {
    let key = issuer
        .keys
        .signer(KeyAlgorithm::Hs512)
        .ok_or(Reason::NoSigningKey)?;
    sign(
        &IdentityToken {
            iss: issuer.url.to_owned(),
            sub: session.user_id,
            sid: session.id,
            iat: issuer.now.timestamp(),
            exp: session.expires_at.timestamp(),
        },
        key,
    )
}

/// The live session and enabled user the cookie names; `None` for anything else.
pub async fn sso_session(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    issuer: &Issuer<'_>,
    cookie: Option<&str>,
) -> OAuthResult<Option<(UserSession, User)>> {
    let Some(token) = cookie.and_then(|cookie| verify::<IdentityToken>(cookie, issuer.keys).ok())
    else {
        return Ok(None);
    };
    let unexpired = DateTime::from_timestamp(token.exp, 0).is_some_and(|exp| exp > issuer.now);
    if token.iss != issuer.url || !unexpired {
        return Ok(None);
    }
    let context = realm.context();
    let Some(session) = tx
        .user_sessions()
        .get(context, token.sid, issuer.now)
        .await?
        .filter(|session| session.user_id == token.sub)
    else {
        return Ok(None);
    };
    Ok(tx
        .users()
        .get(context, session.user_id)
        .await?
        .filter(|user| user.enabled)
        .map(|user| (session, user)))
}
