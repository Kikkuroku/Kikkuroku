use std::fmt;
use std::net::IpAddr;

use kc_crypto::x509::Certificate;

use chrono::TimeDelta;
use kc_authn::Compensations;
use kc_crypto::{hash_secret, random_token, verify_secret};
use kc_model::{
    AuthenticationSession, Locale, Quotas, REDACTED, Realm, Secret, SecretHash, Timestamp,
    UserAgent,
};
use kc_oidc::Issuer;
use kc_oidc::authorize::Responder;
use kc_storage::TenantTransaction;

use crate::error::{LoginError, LoginResult};
use crate::vocabulary::BINDING_BYTES;

/// One browser request to a realm.
#[derive(Clone, Copy)]
pub struct Browser<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    pub issuer: Issuer<'a>,
    pub ip_address: Option<IpAddr>,
    pub user_agent: Option<&'a UserAgent>,
    /// The binding secret from the browser's authentication cookie.
    pub binding: Option<&'a Secret>,
    /// The browser's identity (single sign-on) cookie.
    pub identity: Option<&'a str>,
    /// The browser's restart cookie.
    pub restart: Option<&'a str>,
    /// The locale the user picked on this request (`kc_locale`), one the realm supports.
    pub locale: Option<&'a Locale>,
    /// The browser's TLS client certificate, checked by the server's trust anchors if any.
    pub client_certificate: Option<&'a Certificate>,
    /// How many users the realm's tenant may hold, among others.
    pub quotas: &'a Quotas,
    pub navigation: Navigation,
    /// What the login's steps did outside `tx`: run when `tx` does not commit, discarded when
    /// it does, by whoever commits it.
    pub compensations: &'a Compensations,
}

/// How the browser asked: navigating to the page, or loading it into another one (an image, a
/// frame, a script's request), as its fetch metadata says. Without fetch metadata, a navigation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Navigation {
    #[default]
    TopLevel,
    Embedded,
}

impl<'a> Browser<'a> {
    /// Answers the client's authorization request on this browser's realm.
    pub(crate) fn responder(&self) -> Responder<'a> {
        Responder {
            issuer: self.issuer,
            realm: self.realm,
        }
    }
}

impl Browser<'_> {
    /// Whether `session` belongs to this browser.
    pub(crate) fn owns(&self, session: &AuthenticationSession) -> bool {
        self.binding
            .is_some_and(|secret| verify_secret(&session.browser, secret.expose()))
    }

    /// The hash of the browser's binding secret, and the new secret when it had none.
    pub(crate) fn binding_hash(&self) -> LoginResult<(SecretHash, Option<Secret>)> {
        let new_binding = match self.binding {
            Some(_) => None,
            None => Some(random_token(BINDING_BYTES)?),
        };
        let hash = self
            .binding
            .or(new_binding.as_ref())
            .map(|secret| hash_secret(secret.expose()))
            .ok_or_else(|| LoginError::internal("no browser binding"))?;
        Ok((hash, new_binding))
    }

    /// When a login that starts now expires.
    pub(crate) fn login_expiry(&self) -> Timestamp {
        let now = self.issuer.now;
        TimeDelta::from_std(self.realm.tokens.login_timeout)
            .ok()
            .and_then(|timeout| now.checked_add_signed(timeout))
            .unwrap_or(now)
    }
}

impl fmt::Debug for Browser<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Browser")
            .field("realm", &self.realm.name)
            .finish_non_exhaustive()
    }
}

/// Cookies to set alongside the outcome.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cookies {
    /// A new binding secret, when the browser had none.
    pub binding: Option<Secret>,
    /// The identity cookie of the user session the browser is now signed in with.
    pub identity: Option<Identity>,
    /// Lets the login start over with the same request if its session expires.
    pub restart: Option<Identity>,
}

/// `Debug` redacts the value.
#[derive(Clone, PartialEq, Eq)]
pub struct Identity {
    pub value: String,
    pub expires_at: kc_model::Timestamp,
    /// Kept beyond the browser session (remember me); otherwise a session cookie.
    pub persistent: bool,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("value", &REDACTED)
            .field("expires_at", &self.expires_at)
            .field("persistent", &self.persistent)
            .finish()
    }
}
