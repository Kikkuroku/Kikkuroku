mod oidc;
mod outcome;
mod saml_confirmation;
mod saml_logout;

use kc_authn::Message;
use kc_core::Dispatch;
use kc_model::{
    KeyAlgorithm, Locale, Realm, Secret, StringMap, TimeDelta, Timestamp, UserSessionId,
};
use kc_oidc::authorize::AuthorizationResponse;
use kc_oidc::endpoint::EndpointContext;
use kc_oidc::logout::LoggedOut;
use kc_oidc::{
    Issuer, MapperRegistry, OAuthError, OAuthErrorKind, OAuthResult, Params, Reason, TokenClaims,
    sign, verify,
};
use serde::{Deserialize, Serialize};

pub use self::saml_confirmation::SamlLogoutAsked;
use crate::error::LoginResult;
use crate::service::Browser;
use crate::vocabulary::LOGOUT_CONFIRMATION_TOKEN_TYPE;

/// The logout confirmation form's token: the request's parameters, or the SAML logout request
/// asked about, and the session it ends, signed with the realm's HS512 key and valid as long
/// as a login may take.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutConfirmation {
    pub iss: String,
    pub exp: i64,
    pub sid: UserSessionId,
    pub params: StringMap,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saml: Option<SamlLogoutAsked>,
}

impl TokenClaims for LogoutConfirmation {
    const TYPE: &'static str = LOGOUT_CONFIRMATION_TOKEN_TYPE;
}

/// What becomes of the browser's identity cookie once a logout ended sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserIdentity {
    /// The browser's session ended, or it had none: the cookie goes.
    Cleared,
    /// The browser's session lives on, as the logout ended other sessions or none.
    Kept,
}

/// What the browser is shown after a logout request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogoutOutcome {
    /// Ask the user before ending the browser's session; the form posts `confirmation` back.
    Confirm { confirmation: String },
    /// Sessions ended: settle the identity cookie as `identity` says, tell the front-channel
    /// clients, then go on as `then` says (back to the client, or on to the identity provider
    /// the session came from) or say the user is logged out.
    LoggedOut {
        logged_out: LoggedOut,
        then: Option<AuthorizationResponse>,
        identity: BrowserIdentity,
    },
    /// The request cannot go on.
    Error(Message),
}

#[derive(Debug)]
pub struct Logout {
    pub outcome: LogoutOutcome,
    /// The request's `ui_locales`, preferred for the page's language.
    pub ui_locales: Vec<Locale>,
    /// Events stored with the logout; send them after the transaction committed.
    pub events: Vec<Dispatch>,
    /// A new binding secret for the browser, when it had none and the logout goes on at an
    /// identity provider: the way back is taken from this browser only.
    pub binding: Option<Secret>,
}

pub(crate) fn endpoint<'a>(
    browser: Browser<'a>,
    registry: &'a MapperRegistry,
) -> EndpointContext<'a> {
    EndpointContext {
        tx: browser.tx,
        realm: browser.realm,
        issuer: browser.issuer,
        registry,
    }
}

/// An invalid request is shown as such; failures of the server are its own.
pub(super) fn refused(err: OAuthError) -> LoginResult<Logout> {
    match err.kind() {
        OAuthErrorKind::ServerError | OAuthErrorKind::TemporarilyUnavailable => Err(err.into()),
        _ => {
            tracing::debug!(error = %err, "logout request refused");
            Ok(Logout::error(Message::InvalidRequest))
        }
    }
}

/// The confirmation form's token for ending `session` as `params` ask.
pub(super) fn confirmation(
    issuer: &Issuer<'_>,
    realm: &Realm,
    session: UserSessionId,
    params: &Params,
) -> OAuthResult<String> {
    sealed(issuer, realm, session, params.to_map(), None)
}

/// The confirmation form's token for ending `session` as `params`, or else `saml`, ask.
fn sealed(
    issuer: &Issuer<'_>,
    realm: &Realm,
    session: UserSessionId,
    params: StringMap,
    saml: Option<SamlLogoutAsked>,
) -> OAuthResult<String> {
    let key = issuer
        .keys
        .signer(KeyAlgorithm::Hs512)
        .ok_or(Reason::NoSigningKey)?;
    let expires_at = TimeDelta::try_from(realm.tokens.login_timeout)
        .ok()
        .and_then(|lifespan| issuer.now.checked_add(lifespan))
        .unwrap_or(issuer.now);
    sign(
        &LogoutConfirmation {
            iss: issuer.url.to_owned(),
            exp: expires_at.unix_seconds(),
            sid: session,
            params,
            saml,
        },
        key,
    )
}

/// The confirmation `token` carries, if this issuer signed it and it has not expired.
pub(super) fn confirmed(issuer: &Issuer<'_>, token: &str) -> Option<LogoutConfirmation> {
    verify::<LogoutConfirmation>(token, issuer.keys)
        .ok()
        .filter(|confirmation| {
            confirmation.iss == issuer.url
                && Timestamp::from_unix_seconds(confirmation.exp)
                    .is_some_and(|exp| exp > issuer.now)
        })
}
