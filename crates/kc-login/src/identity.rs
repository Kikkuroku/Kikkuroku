use kc_crypto::{CryptoResult, hash_secret, random_token, verify_secret};
use kc_model::{Realm, Secret, SecretHash, Timestamp, User, UserSession, UserSessionId};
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

/// The live session and enabled user the cookie opens; `None` for anything else.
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
    Ok(tx
        .users()
        .get(context, session.user_id)
        .await?
        .filter(|user| user.enabled)
        .map(|user| (session, user)))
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
