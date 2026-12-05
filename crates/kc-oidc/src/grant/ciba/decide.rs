use crate::grant::set_up::set_up;
use kc_core::{client_session_expiry, user_session_expiry};
use kc_model::{
    Client, ClientIdentifier, ClientSession, ConsentScreen, EventId, EventKind, LoginEvent, Realm,
    RealmContext, SessionKind, Timestamp, UserConsent, UserId, UserSession, UserSessionId,
};
use kc_storage::TenantTransaction;
use serde::{Deserialize, Serialize};

use super::ping::Ping;
use super::record::{AuthenticationStatus, PendingAuthentication, callback_key};
use crate::error::{OAuthResult, Reason};
use crate::scope::{GrantedScopes, ScopeRequest};
use crate::vocabulary::ciba::event_error;
use crate::vocabulary::single_use as namespace;

/// What the authentication device reports on a request; other members are ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelResponse {
    pub status: ChannelStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ChannelStatus {
    /// The user approved the request.
    Succeed,
    /// The user turned the request down.
    Unauthorized,
    /// The request was cancelled on the device.
    Cancelled,
}

/// The decision recorded for a backchannel authentication request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub client_id: ClientIdentifier,
    pub user_id: UserId,
    pub verdict: Verdict,
    /// To send once the decision is committed, for a client in the ping mode.
    pub ping: Option<Ping>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// The approval started `session`, which the client's tokens belong to.
    Approved {
        session: UserSessionId,
    },
    Unauthorized,
    Cancelled,
}

impl Decision {
    /// The login event recording the decision: a login into the new session, or a failed login.
    pub fn event(&self, id: EventId, realm: RealmContext, now: Timestamp) -> LoginEvent {
        let event = LoginEvent::new(id, realm, EventKind::Login, now)
            .for_client(self.client_id.clone())
            .for_user(self.user_id);
        match self.verdict {
            Verdict::Approved { session } => event.in_session(session),
            Verdict::Unauthorized => event.failed(event_error::CONSENT_DENIED),
            Verdict::Cancelled => event.failed(event_error::NOT_ALLOWED),
        }
    }
}

/// Records the decision the authentication device reports with the callback `token`. An
/// approval starts a session of the user with the client's part in it, holding the requested
/// scopes, and adds them to the user's consent when the client asks for consent. A used token,
/// one of an expired request and one of a request of a disabled client are `invalid_token`.
pub async fn decide_authentication(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    token: &str,
    response: ChannelResponse,
    now: Timestamp,
) -> OAuthResult<Decision> {
    let context = realm.context();
    let link = tx
        .single_use()
        .take(context, &callback_key(token), now)
        .await?
        .ok_or(Reason::InvalidToken)?;
    let key = link
        .value
        .get(namespace::RECORD)
        .cloned()
        .ok_or(Reason::InvalidToken)?;
    let entry = tx
        .single_use()
        .take(context, &key, now)
        .await?
        .ok_or(Reason::InvalidToken)?;
    let record = PendingAuthentication::of(&entry)
        .filter(|record| record.status == AuthenticationStatus::Pending)
        .ok_or(Reason::InvalidToken)?;
    tx.single_use()
        .take(context, &record.pending_key(), now)
        .await?;
    let client = tx
        .clients()
        .get(context, record.client_id)
        .await?
        .filter(|client| client.enabled)
        .ok_or(Reason::InvalidToken)?;
    let verdict = match response.status {
        ChannelStatus::Succeed => Verdict::Approved {
            session: approve(tx, realm, &client, &record, now).await?,
        },
        ChannelStatus::Unauthorized => Verdict::Unauthorized,
        ChannelStatus::Cancelled => Verdict::Cancelled,
    };
    let status = match verdict {
        Verdict::Approved { session } => AuthenticationStatus::Approved {
            user_session_id: session,
        },
        Verdict::Unauthorized | Verdict::Cancelled => AuthenticationStatus::Denied,
    };
    let user_id = record.user_id;
    let ping = record.ping.clone();
    let decided = PendingAuthentication { status, ..record };
    tx.single_use()
        .put_if_absent(decided.entry(context, key, entry.expires_at)?, now)
        .await?;
    Ok(Decision {
        client_id: client.client_id,
        user_id,
        verdict,
        ping,
    })
}

/// A new session of the request's user with the client's part in it.
async fn approve(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    client: &Client,
    record: &PendingAuthentication,
    now: Timestamp,
) -> OAuthResult<UserSessionId> {
    let context = realm.context();
    let user = tx
        .users()
        .get(context, record.user_id)
        .await?
        .filter(|user| user.enabled && set_up(user))
        .ok_or(Reason::UserInactive)?;
    let scopes = GrantedScopes::grant(
        client,
        tx.client_scopes().list(context).await?,
        &ScopeRequest::parse(Some(&record.scope)),
    )?;
    let settings = &realm.sessions;
    let expires_at = user_session_expiry(settings, SessionKind::Online, false, now, now);
    let session = tx
        .user_sessions()
        .create(UserSession::new(
            UserSessionId::generate(),
            context,
            user.id,
            SessionKind::Online,
            now,
            expires_at,
        ))
        .await?;
    tx.client_sessions()
        .put(ClientSession {
            scopes: scopes.ids(),
            ..ClientSession::new(
                &session,
                client.id,
                now,
                client_session_expiry(settings, &session, now, now),
            )
        })
        .await?;
    if client.consent_required {
        consent(tx, context, client, user.id, &scopes, now).await?;
    }
    Ok(session.id)
}

/// Adds the granted scopes shown on consent screens to the user's consent for the client.
async fn consent(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    client: &Client,
    user: UserId,
    scopes: &GrantedScopes,
    now: Timestamp,
) -> OAuthResult<()> {
    let shown = scopes
        .scopes()
        .iter()
        .filter(|scope| scope.consent_screen != ConsentScreen::Hidden)
        .map(|scope| scope.id);
    let consents = tx.user_consents();
    match consents.get(realm, user, client.id).await? {
        Some(existing) => consents.update(existing.granting(shown, now)).await?,
        None => {
            consents
                .create(UserConsent::new(realm, user, client.id, now).granting(shown, now))
                .await?
        }
    };
    Ok(())
}
