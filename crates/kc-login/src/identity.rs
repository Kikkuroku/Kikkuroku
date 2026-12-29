use kc_crypto::{CryptoResult, hash_secret, random_token, verify_secret};
use kc_model::{Realm, Secret, SecretHash, Timestamp, User, UserSession, UserSessionId};
use kc_oidc::impersonation::still_open;
use kc_storage::{StorageResult, TenantTransaction};

use crate::vocabulary::{SSO_COOKIE_SEPARATOR, SSO_SECRET_BYTES};

/// The single sign-on cookie: names a user session and carries the secret whose hash the
/// session stores. No key signs it; ending the session or dropping its hash revokes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsoCookie {
    pub session: UserSessionId,
    secret: Secret,
}

impl SsoCookie {
    pub fn new(session: UserSessionId, secret: Secret) -> Self {
        Self { session, secret }
    }

    pub fn parse(value: &str) -> Option<Self> {
        let (session, secret) = value.split_once(SSO_COOKIE_SEPARATOR)?;
        Some(Self {
            session: session.parse().ok()?,
            secret: Secret::new(secret),
        })
    }

    pub fn value(&self) -> String {
        [
            self.session.to_string().as_str(),
            SSO_COOKIE_SEPARATOR,
            self.secret.expose(),
        ]
        .concat()
    }

    /// Whether the cookie signs the browser in with `session`.
    pub fn opens(&self, session: &UserSession) -> bool {
        session.id == self.session
            && session
                .browser
                .as_ref()
                .is_some_and(|hash| verify_secret(hash, self.secret.expose()))
    }
}

/// The live session and enabled user the cookie opens; `None` for anything else, also when the
/// session started and the user last authenticated in it before the realm or the user revoked
/// what was issued so far, and when whoever impersonates the user in it no longer does.
pub async fn sso_session(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    now: Timestamp,
    cookie: Option<&str>,
) -> StorageResult<Option<(UserSession, User)>> {
    let Some(cookie) = cookie.and_then(SsoCookie::parse) else {
        return Ok(None);
    };
    let context = realm.context();
    let Some(session) = tx
        .user_sessions()
        .get(context, cookie.session, now)
        .await?
        .filter(|session| cookie.opens(session))
    else {
        return Ok(None);
    };
    if !still_open(tx, context, &session, now).await? {
        return Ok(None);
    }
    Ok(tx
        .users()
        .get(context, session.user_id)
        .await?
        .filter(|user| user.enabled)
        .filter(|user| {
            authenticated_since(
                session.authenticated_at.max(session.started_at),
                [realm.tokens.revoked_before, user.revoked_before],
            )
        })
        .map(|user| (session, user)))
}

/// Whether a login at `authenticated_at` came at or after every one of `revocations`. A session
/// counts from its start or its last authentication, whichever is later: one started after a
/// revocation is a new login, even when an identity provider authenticated the user before.
fn authenticated_since(authenticated_at: Timestamp, revocations: [Option<Timestamp>; 2]) -> bool {
    revocations
        .into_iter()
        .flatten()
        .all(|revoked_before| authenticated_at >= revoked_before)
}

/// A new single sign-on secret and its hash, for the user session a login may start.
pub(crate) struct SsoSecret {
    secret: Secret,
    hash: SecretHash,
}

impl SsoSecret {
    pub(crate) fn generate() -> CryptoResult<Self> {
        let secret = random_token(SSO_SECRET_BYTES)?;
        let hash = hash_secret(secret.expose());
        Ok(Self { secret, hash })
    }

    pub(crate) fn hash(&self) -> &SecretHash {
        &self.hash
    }

    /// The cookie that signs the browser in with `session`: carrying this secret when the
    /// session is new, else the browser's `current` one.
    pub(crate) fn cookie(&self, session: &UserSession, current: Option<&str>) -> Option<SsoCookie> {
        [
            Some(SsoCookie::new(session.id, self.secret.clone())),
            current.and_then(SsoCookie::parse),
        ]
        .into_iter()
        .flatten()
        .find(|cookie| cookie.opens(session))
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{TimeDelta, Timestamp};

    use super::*;

    #[test]
    fn sessions_authenticated_before_a_revocation_sign_nobody_in() {
        let now = Timestamp::now();
        let earlier = now - TimeDelta::minutes(1);
        assert!(authenticated_since(now, [None, None]));
        assert!(authenticated_since(now, [Some(now), Some(earlier)]));
        assert!(!authenticated_since(earlier, [Some(now), None]));
        assert!(!authenticated_since(earlier, [None, Some(now)]));
    }
}
