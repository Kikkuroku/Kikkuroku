use std::collections::BTreeSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::assurance::Assurance;
use crate::context::{RealmContext, TenantContext, impl_realm_scoped};
use crate::ids::{ClientId, ClientScopeId, RealmId, TenantId, UserId, UserSessionId};
use crate::names::{Alias, RealmName, TenantName};
use crate::refresh_tokens::RefreshTokenState;
use crate::secret::SecretHash;
use crate::{StringMap, Timestamp};

/// The longest `User-Agent` a session keeps, in characters; longer ones are cut.
pub const MAX_USER_AGENT_CHARS: usize = 512;

/// A user's login session. Storage drops it once `expires_at` has passed; refreshing a session
/// moves `expires_at` according to the realm's session limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSession {
    pub id: UserSessionId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub user_id: UserId,
    pub kind: SessionKind,
    pub remember_me: bool,
    pub started_at: Timestamp,
    /// When the user last authenticated; signing in with the session alone does not count.
    pub authenticated_at: Timestamp,
    /// The levels of authentication the user reached in this session and the methods used.
    pub assurance: Assurance,
    pub last_refresh: Timestamp,
    pub expires_at: Timestamp,
    pub ip_address: Option<IpAddr>,
    /// The browser the user signed in with, as it named itself last.
    pub user_agent: Option<UserAgent>,
    pub broker: Option<BrokerSession>,
    pub notes: StringMap,
    /// Set on a session someone else acts in.
    pub impersonated_by: Option<Impersonation>,
    /// Set on an actor's session while it impersonates: the session it acts in.
    pub impersonating: Option<UserSessionId>,
    /// The realm of the session `impersonating` names, unless it is the session's own.
    pub impersonating_in: Option<RealmContext>,
    /// Hash of the secret in the browser's single sign-on cookie; without it no browser signs
    /// in with the session.
    pub browser: Option<SecretHash>,
    /// Whether a login of this server authenticated the user in the session.
    pub origin: SessionOrigin,
}

/// A browser's `User-Agent` header as sessions keep it: trimmed, at most
/// [`MAX_USER_AGENT_CHARS`] characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UserAgent(String);

impl UserAgent {
    /// `None` for a blank header.
    pub fn from_header(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        (!trimmed.is_empty()).then(|| Self(trimmed.chars().take(MAX_USER_AGENT_CHARS).collect()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The user acting in a session that belongs to someone else, and the session they act from.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Impersonation {
    pub actor: UserId,
    pub actor_session: UserSessionId,
    /// Where the actor signed in; the impersonated user's own realm when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<ActorHome>,
}

/// The realm an actor signed in to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ActorHome {
    pub context: RealmContext,
    pub tenant: TenantName,
    pub realm: RealmName,
    /// The realm's issuer identifier.
    pub issuer: String,
}

impl Impersonation {
    /// The realm of the actor and their session, for a session of the realm `own`.
    pub fn realm_within(&self, own: RealmContext) -> RealmContext {
        self.home.as_ref().map_or(own, |home| home.context)
    }
}

impl UserSession {
    #[must_use]
    pub fn new(
        id: UserSessionId,
        realm: RealmContext,
        user_id: UserId,
        kind: SessionKind,
        started_at: Timestamp,
        expires_at: Timestamp,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            user_id,
            kind,
            remember_me: false,
            started_at,
            authenticated_at: started_at,
            assurance: Assurance::default(),
            last_refresh: started_at,
            expires_at,
            ip_address: None,
            user_agent: None,
            broker: None,
            notes: StringMap::new(),
            impersonated_by: None,
            impersonating: None,
            impersonating_in: None,
            browser: None,
            origin: SessionOrigin::Grant,
        }
    }

    #[must_use]
    pub fn with_user_agent(self, user_agent: Option<UserAgent>) -> Self {
        Self { user_agent, ..self }
    }

    /// The session, bound to the browser holding the secret hashed as `hash`.
    #[must_use]
    pub fn with_browser(self, hash: SecretHash) -> Self {
        Self {
            browser: Some(hash),
            ..self
        }
    }

    #[must_use]
    pub fn with_impersonated_by(self, impersonation: Impersonation) -> Self {
        Self {
            impersonated_by: Some(impersonation),
            ..self
        }
    }

    #[must_use]
    pub fn with_impersonating(self, session: Option<UserSessionId>) -> Self {
        Self {
            impersonating: session,
            impersonating_in: None,
            ..self
        }
    }

    /// The session, its user acting in `session` of `realm`.
    #[must_use]
    pub fn with_impersonating_in(self, realm: RealmContext, session: UserSessionId) -> Self {
        let own = self.realm_context() == realm;
        Self {
            impersonating_in: (!own).then_some(realm),
            ..self.with_impersonating(Some(session))
        }
    }

    /// The session its user acts in, and that session's realm.
    pub fn acting_in(&self) -> Option<(RealmContext, UserSessionId)> {
        self.impersonating.map(|session| {
            let realm = self
                .impersonating_in
                .unwrap_or_else(|| self.realm_context());
            (realm, session)
        })
    }

    /// The session with `notes` added, replacing notes of the same names.
    #[must_use]
    pub fn with_notes(self, notes: impl IntoIterator<Item = (String, String)>) -> Self {
        Self {
            notes: self.notes.into_iter().chain(notes).collect(),
            ..self
        }
    }

    /// The session used at `now`, to expire at `expires_at`; a session someone else acts in is
    /// never prolonged.
    #[must_use]
    pub fn refreshed(self, now: Timestamp, expires_at: Timestamp) -> Self {
        let expires_at = match self.impersonated_by {
            Some(_) => expires_at.min(self.expires_at),
            None => expires_at,
        };
        Self {
            last_refresh: now,
            expires_at,
            ..self
        }
    }

    /// The session after a login at `now` that ended in it.
    #[must_use]
    pub fn signed_in(self, sign_in: SignIn, now: Timestamp) -> Self {
        match sign_in {
            SignIn::SingleSignOn => self,
            SignIn::StepUp(assurance) => Self {
                authenticated_at: now,
                assurance: self.assurance.merged(assurance),
                origin: SessionOrigin::Login,
                ..self
            },
            SignIn::Fresh(assurance) => Self {
                authenticated_at: now,
                assurance,
                origin: SessionOrigin::Login,
                ..self
            },
        }
    }

    pub fn is_expired(&self, now: Timestamp) -> bool {
        now >= self.expires_at
    }

    fn realm_context(&self) -> RealmContext {
        TenantContext::new(self.tenant_id).realm(self.realm_id)
    }
}

impl_realm_scoped!(UserSession => UserSession);

/// How a login used the user session it ended in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignIn {
    /// Signed in with the session alone.
    SingleSignOn,
    /// Authenticated on top of the session: what it proved before still counts.
    StepUp(Assurance),
    /// Authenticated afresh: only what this login proved counts.
    Fresh(Assurance),
}

/// How a session came to be: a login of this server authenticated the user in it, or a grant
/// started it on someone else's word. Sessions stored before this was recorded read as logins.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionOrigin {
    #[default]
    Login,
    Grant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    Online,
    /// Backs offline tokens; survives logout of the online session.
    Offline,
}

/// The external session a brokered login came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerSession {
    pub identity_provider: Alias,
    /// The provider's session id (`sid`), when it names one.
    pub session_id: Option<String>,
    pub subject: String,
}

/// A client's part of a user session; at most one per (user session, client).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientSession {
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub user_session_id: UserSessionId,
    pub client_id: ClientId,
    pub started_at: Timestamp,
    pub last_refresh: Timestamp,
    pub expires_at: Timestamp,
    pub redirect_uri: Option<Url>,
    pub scopes: BTreeSet<ClientScopeId>,
    pub refresh_tokens: RefreshTokenState,
    pub notes: StringMap,
}

impl ClientSession {
    #[must_use]
    pub fn new(
        session: &UserSession,
        client_id: ClientId,
        started_at: Timestamp,
        expires_at: Timestamp,
    ) -> Self {
        Self {
            tenant_id: session.tenant_id,
            realm_id: session.realm_id,
            user_session_id: session.id,
            client_id,
            started_at,
            last_refresh: started_at,
            expires_at,
            redirect_uri: None,
            scopes: BTreeSet::new(),
            refresh_tokens: RefreshTokenState::default(),
            notes: StringMap::new(),
        }
    }

    #[must_use]
    pub fn refreshed(self, now: Timestamp, expires_at: Timestamp) -> Self {
        Self {
            last_refresh: now,
            expires_at,
            ..self
        }
    }
}

impl_realm_scoped!(ClientSession => ClientSession);

#[cfg(test)]
mod tests {
    use crate::{TimeDelta, Timestamp};

    use super::*;
    use crate::assurance::{AuthenticationLevel, AuthenticationMethod};
    use crate::context::TenantContext;

    const AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64)";
    const BLANK: &str = " \t";
    const FILLER: &str = "x";
    const NOTE: &str = "note";
    const OTHER_NOTE: &str = "other";

    fn session(start: Timestamp) -> UserSession {
        UserSession::new(
            UserSessionId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            UserId::generate(),
            SessionKind::Online,
            start,
            start + TimeDelta::hours(1),
        )
    }

    #[test]
    fn notes_are_added_and_replace_those_of_the_same_name() {
        let noted = session(Timestamp::now())
            .with_notes([(NOTE.to_owned(), AGENT.to_owned())])
            .with_notes([
                (NOTE.to_owned(), FILLER.to_owned()),
                (OTHER_NOTE.to_owned(), AGENT.to_owned()),
            ]);
        assert_eq!(
            noted.notes,
            StringMap::from([
                (NOTE.to_owned(), FILLER.to_owned()),
                (OTHER_NOTE.to_owned(), AGENT.to_owned()),
            ])
        );
    }

    #[test]
    fn sessions_someone_else_acts_in_are_never_prolonged() {
        let start = Timestamp::now();
        let own = session(start);
        let later = own.expires_at + TimeDelta::hours(1);
        let sooner = own.expires_at - TimeDelta::minutes(30);
        let acted_in = own.clone().with_impersonated_by(Impersonation {
            actor: UserId::generate(),
            actor_session: UserSessionId::generate(),
            home: None,
        });
        assert_eq!(own.clone().refreshed(start, later).expires_at, later);
        assert_eq!(
            acted_in.clone().refreshed(start, later).expires_at,
            own.expires_at
        );
        assert_eq!(acted_in.refreshed(start, sooner).expires_at, sooner);
    }

    #[test]
    fn the_session_a_user_acts_in_is_named_with_its_realm() {
        let actor = session(Timestamp::now());
        let own = actor.realm_context();
        let elsewhere = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let acting = UserSessionId::generate();
        assert_eq!(actor.acting_in(), None);
        for realm in [own, elsewhere] {
            assert_eq!(
                actor
                    .clone()
                    .with_impersonating_in(realm, acting)
                    .acting_in(),
                Some((realm, acting))
            );
        }
        let within = actor
            .with_impersonating_in(elsewhere, acting)
            .with_impersonating(Some(acting));
        assert_eq!(within.acting_in(), Some((own, acting)));
    }

    #[test]
    fn user_agents_are_trimmed_and_cut() {
        let padded = [BLANK, AGENT, BLANK].concat();
        assert_eq!(UserAgent::from_header(&padded).unwrap().as_str(), AGENT);
        assert_eq!(UserAgent::from_header(BLANK), None);
        let long = FILLER.repeat(MAX_USER_AGENT_CHARS + 1);
        assert_eq!(
            UserAgent::from_header(&long)
                .unwrap()
                .as_str()
                .chars()
                .count(),
            MAX_USER_AGENT_CHARS
        );
    }

    #[test]
    fn sessions_count_as_logins_once_a_login_authenticated_the_user_in_them() {
        let now = Timestamp::now();
        let started = session(now);
        assert_eq!(started.origin, SessionOrigin::Grant);
        assert_eq!(
            started.clone().signed_in(SignIn::SingleSignOn, now).origin,
            SessionOrigin::Grant
        );
        for sign_in in [
            SignIn::Fresh(Assurance::default()),
            SignIn::StepUp(Assurance::default()),
        ] {
            assert_eq!(
                started.clone().signed_in(sign_in, now).origin,
                SessionOrigin::Login
            );
        }
    }

    #[test]
    fn step_up_adds_to_what_the_session_proved_and_fresh_logins_replace_it() {
        let start = Timestamp::now();
        let later = start + TimeDelta::minutes(5);
        let password = Assurance::default()
            .with_level(AuthenticationLevel::new(1), start)
            .with_method(AuthenticationMethod::Password);
        let otp = Assurance::default()
            .with_level(AuthenticationLevel::new(2), later)
            .with_method(AuthenticationMethod::OneTimePassword);
        let session = session(start).signed_in(SignIn::Fresh(password.clone()), start);
        assert_eq!(session.authenticated_at, start);
        assert_eq!(
            session.clone().signed_in(SignIn::SingleSignOn, later),
            session
        );

        let stepped_up = session
            .clone()
            .signed_in(SignIn::StepUp(otp.clone()), later);
        assert_eq!(stepped_up.authenticated_at, later);
        assert_eq!(stepped_up.assurance, password.merged(otp.clone()));

        let fresh = session.signed_in(SignIn::Fresh(otp.clone()), later);
        assert_eq!(fresh.assurance, otp);
    }
}
