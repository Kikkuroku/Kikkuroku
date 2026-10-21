use std::collections::BTreeSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{ClientId, ClientScopeId, RealmId, TenantId, UserId, UserSessionId};
use crate::names::Alias;
use crate::{StringMap, Timestamp};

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
    pub last_refresh: Timestamp,
    pub expires_at: Timestamp,
    pub ip_address: Option<IpAddr>,
    pub broker: Option<BrokerSession>,
    pub notes: StringMap,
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
            last_refresh: started_at,
            expires_at,
            ip_address: None,
            broker: None,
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

    pub fn is_expired(&self, now: Timestamp) -> bool {
        now >= self.expires_at
    }
}

impl_realm_scoped!(UserSession => UserSession);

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
    pub session_id: String,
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
    /// `jti` of the refresh token that may be used next (refresh token rotation).
    pub refresh_token_id: Option<String>,
    pub refresh_token_uses: u32,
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
            refresh_token_id: None,
            refresh_token_uses: 0,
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
