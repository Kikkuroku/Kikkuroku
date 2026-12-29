use kc_core::user_session_expiry;
use kc_crypto::random_token;
use kc_model::{
    ActorHome, ClientIdentifier, Impersonation, Realm, SessionKind, TimeDelta, Timestamp, UserId,
    UserSession, UserSessionId, Username,
};
use serde::{Deserialize, Serialize};
use url::Url;

use super::acted_in;
use crate::action_link::link_url;
use crate::error::OAuthResult;
use crate::issue::Issuer;
use crate::token::TokenClaims;
use crate::vocabulary::{impersonation_link, token_type};

/// Who opens an impersonation link's session, from which session of theirs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Impersonator {
    pub sub: UserId,
    pub username: Username,
    pub sid: UserSessionId,
    pub home: ActorHome,
}

/// The token of an impersonation link: opened once before `exp`, it starts the session `sid` of
/// the user `sub` for the browser, which `act` acts in until `until` at the latest, and leads
/// `back` to the client `azp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpersonationToken {
    pub iss: String,
    pub sub: UserId,
    pub azp: ClientIdentifier,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    pub sid: UserSessionId,
    pub back: Url,
    pub until: Timestamp,
    pub act: Impersonator,
}

impl TokenClaims for ImpersonationToken {
    const TYPE: &'static str = token_type::IMPERSONATION_LINK;
}

impl ImpersonationToken {
    /// A token letting `act` act as `sub` in the session `sid` until `until`, their own
    /// session's end; the link works for a minute, and never longer than that session.
    pub fn new(
        issuer: &Issuer<'_>,
        (sub, sid): (UserId, UserSessionId),
        (azp, back): (ClientIdentifier, Url),
        act: Impersonator,
        until: Timestamp,
    ) -> OAuthResult<Self> {
        let lifespan = TimeDelta::seconds(impersonation_link::LIFESPAN_SECS);
        Ok(Self {
            iss: issuer.url.to_owned(),
            sub,
            azp,
            iat: issuer.now.unix_seconds(),
            exp: issuer
                .now
                .saturating_add(lifespan)
                .min(until)
                .unix_seconds(),
            jti: random_token(impersonation_link::ID_BYTES)?
                .expose()
                .to_owned(),
            sid,
            back,
            until,
            act,
        })
    }

    pub fn expires_at(&self) -> Option<Timestamp> {
        kc_model::Timestamp::from_unix_seconds(self.exp)
    }

    /// Whether the token is this realm's (`issuer`) and has not expired.
    pub fn valid_for(&self, issuer: &Issuer<'_>) -> bool {
        self.iss == issuer.url && self.exp > issuer.now.unix_seconds()
    }

    /// The link that opens the session.
    pub fn url(&self, issuer: &Issuer<'_>) -> OAuthResult<Url> {
        link_url(self, issuer)
    }

    /// The session the link starts in `realm` at `now`. No login authenticated the user in it.
    pub fn session(&self, realm: &Realm, now: Timestamp) -> UserSession {
        let expires_at = user_session_expiry(&realm.sessions, SessionKind::Online, false, now, now)
            .min(self.until);
        let session = UserSession::new(
            self.sid,
            realm.context(),
            self.sub,
            SessionKind::Online,
            now,
            expires_at,
        );
        let impersonation = Impersonation {
            actor: self.act.sub,
            actor_session: self.act.sid,
            home: Some(self.act.home.clone()),
        };
        acted_in(session, impersonation, &self.act.username)
    }
}
