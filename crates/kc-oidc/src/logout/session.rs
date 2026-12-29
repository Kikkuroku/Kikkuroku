use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{Client, SessionKind, StringMap, UserId, UserSession, UserSessionId};

use super::backchannel::BackchannelTarget;
use super::frontchannel::{FrontchannelTarget, SamlParticipant};
use crate::endpoint::EndpointContext;
use crate::error::OAuthResult;

/// Which of a user's sessions a logout ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionScope {
    /// Online sessions; offline sessions keep backing offline tokens.
    Online,
    /// Offline sessions; the user stays signed in.
    Offline,
    /// Online and offline sessions.
    All,
}

/// The sessions a logout ended and the clients to tell, one target per ended client session.
/// A client with both a back-channel and a front-channel logout URL is told on both.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoggedOut {
    pub sessions: Vec<UserSession>,
    pub backchannel: Vec<BackchannelTarget>,
    pub frontchannel: Vec<FrontchannelTarget>,
    pub saml: Vec<SamlParticipant>,
}

/// Ends `session` and its client sessions; a missing or expired session ends nothing. The
/// clients are to be told after the transaction committed.
pub async fn log_out_session(
    ctx: &EndpointContext<'_>,
    session: UserSessionId,
) -> OAuthResult<LoggedOut> {
    match ctx
        .tx
        .user_sessions()
        .get(ctx.realm.context(), session, ctx.issuer.now)
        .await?
    {
        Some(session) => end(ctx, session).await,
        None => Ok(LoggedOut::default()),
    }
}

/// Ends the user's sessions in `scope` like [`log_out_session`], oldest first.
pub async fn log_out_user(
    ctx: &EndpointContext<'_>,
    user: UserId,
    scope: SessionScope,
) -> OAuthResult<LoggedOut> {
    let sessions = ctx
        .tx
        .user_sessions()
        .list_for_user(ctx.realm.context(), user, ctx.issuer.now)
        .await?;
    stream::iter(
        sessions
            .into_iter()
            .filter(|session| scope.includes(session.kind)),
    )
    .then(|session| end(ctx, session))
    .try_fold(LoggedOut::default(), |all, ended| async move {
        Ok(all.and(ended))
    })
    .await
}

/// What ending one client's part of a user's sessions did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientLoggedOut {
    /// The sessions the client had a part in.
    pub parts: Vec<UserSessionId>,
    /// The sessions left without clients, and the client's logout targets.
    pub logged_out: LoggedOut,
}

/// Ends `client`'s part of the user's sessions in `scope`, and the sessions left without
/// clients; tell the client after the commit.
pub async fn log_out_client(
    ctx: &EndpointContext<'_>,
    user: UserId,
    client: &Client,
    scope: SessionScope,
) -> OAuthResult<ClientLoggedOut> {
    let tx = ctx.tx;
    let realm = ctx.realm.context();
    let now = ctx.issuer.now;
    let sessions = tx.user_sessions().list_for_user(realm, user, now).await?;
    stream::iter(
        sessions
            .into_iter()
            .filter(|session| scope.includes(session.kind)),
    )
    .then(|session| async move {
        if !tx
            .client_sessions()
            .delete(realm, session.id, client.id)
            .await?
        {
            return Ok(ClientLoggedOut::default());
        }
        let emptied = tx
            .client_sessions()
            .list_for_session(realm, session.id, now)
            .await?
            .is_empty();
        if emptied {
            tx.user_sessions().delete(realm, session.id).await?;
        }
        Ok(ClientLoggedOut {
            parts: vec![session.id],
            logged_out: LoggedOut {
                backchannel: BackchannelTarget::of(client, &session)
                    .into_iter()
                    .collect(),
                frontchannel: FrontchannelTarget::of(client, &session)
                    .into_iter()
                    .collect(),
                saml: Vec::new(),
                sessions: if emptied { vec![session] } else { Vec::new() },
            },
        })
    })
    .try_fold(ClientLoggedOut::default(), |all, one| async move {
        Ok(ClientLoggedOut {
            parts: all.parts.into_iter().chain(one.parts).collect(),
            logged_out: all.logged_out.and(one.logged_out),
        })
    })
    .await
}

/// Ends `session` and its client sessions.
pub(super) async fn end(ctx: &EndpointContext<'_>, session: UserSession) -> OAuthResult<LoggedOut> {
    let tx = ctx.tx;
    let realm = ctx.realm.context();
    let client_sessions = tx
        .client_sessions()
        .list_for_session(realm, session.id, ctx.issuer.now)
        .await?;
    let clients: Vec<(Client, StringMap)> = stream::iter(client_sessions)
        .then(|client_session| async move {
            tx.clients()
                .get(realm, client_session.client_id)
                .await
                .map(|client| client.map(|client| (client, client_session.notes)))
        })
        .try_filter_map(|client| async move { Ok(client) })
        .try_collect()
        .await?;
    tx.user_sessions().delete(realm, session.id).await?;
    Ok(LoggedOut::ended(session, &clients))
}

impl SessionScope {
    fn includes(self, kind: SessionKind) -> bool {
        matches!(
            (self, kind),
            (Self::All, _)
                | (Self::Online, SessionKind::Online)
                | (Self::Offline, SessionKind::Offline)
        )
    }
}

impl LoggedOut {
    /// `session` ended, and with it the parts `clients` had in it, with their notes.
    fn ended(session: UserSession, clients: &[(Client, StringMap)]) -> Self {
        Self {
            backchannel: clients
                .iter()
                .filter_map(|(client, _)| BackchannelTarget::of(client, &session))
                .collect(),
            frontchannel: clients
                .iter()
                .filter_map(|(client, _)| FrontchannelTarget::of(client, &session))
                .collect(),
            saml: clients
                .iter()
                .filter_map(|(client, notes)| SamlParticipant::of(client, &session, notes))
                .collect(),
            sessions: vec![session],
        }
    }

    /// Both logouts.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        Self {
            sessions: self.sessions.into_iter().chain(other.sessions).collect(),
            backchannel: self
                .backchannel
                .into_iter()
                .chain(other.backchannel)
                .collect(),
            frontchannel: self
                .frontchannel
                .into_iter()
                .chain(other.frontchannel)
                .collect(),
            saml: self.saml.into_iter().chain(other.saml).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{
        BackchannelLogout, ClientId, OidcSettings, RealmContext, RealmId, TenantContext, TenantId,
        Timestamp,
    };
    use url::Url;

    use super::*;

    fn realm() -> RealmContext {
        TenantContext::new(TenantId::generate()).realm(RealmId::generate())
    }

    fn client(realm: RealmContext, client_id: &str, settings: OidcSettings) -> Client {
        Client::new(ClientId::generate(), realm, client_id.parse().unwrap()).with_oidc(settings)
    }

    fn session(realm: RealmContext) -> UserSession {
        let now = Timestamp::now();
        UserSession::new(
            UserSessionId::generate(),
            realm,
            UserId::generate(),
            SessionKind::Online,
            now,
            now,
        )
    }

    #[test]
    fn clients_are_told_through_the_channels_they_registered() {
        let realm = realm();
        let backchannel = BackchannelLogout {
            url: Url::parse("https://api.example/logout").unwrap(),
            session_required: true,
            revoke_offline_sessions: false,
        };
        let frontchannel = Url::parse("https://web.example/logout").unwrap();
        let clients = [
            client(realm, "plain", OidcSettings::default()),
            client(
                realm,
                "api",
                OidcSettings {
                    backchannel_logout: Some(backchannel.clone()),
                    ..OidcSettings::default()
                },
            ),
            client(
                realm,
                "web",
                OidcSettings {
                    frontchannel_logout_url: Some(frontchannel.clone()),
                    backchannel_logout: Some(backchannel.clone()),
                    ..OidcSettings::default()
                },
            ),
        ];
        let session = session(realm);
        let noted: Vec<(Client, StringMap)> = clients
            .iter()
            .map(|client| (client.clone(), StringMap::new()))
            .collect();
        let logged_out = LoggedOut::ended(session.clone(), &noted);
        let backchannel_clients: Vec<&str> = logged_out
            .backchannel
            .iter()
            .map(|target| target.client.client_id.as_str())
            .collect();
        assert_eq!(backchannel_clients, ["api", "web"]);
        let [web] = logged_out.frontchannel.as_slice() else {
            panic!("expected one front-channel target");
        };
        assert_eq!(web.client.client_id, "web");
        assert_eq!(web.url, frontchannel);
        assert!(
            logged_out
                .backchannel
                .iter()
                .all(|target| target.session == session.id
                    && target.user == session.user_id
                    && target.settings == backchannel)
        );

        let both = logged_out.clone().and(logged_out);
        assert_eq!(both.sessions.len(), 2);
        assert_eq!(both.backchannel.len(), 4);
    }

    #[test]
    fn offline_sessions_survive_online_logout() {
        assert!(SessionScope::Online.includes(SessionKind::Online));
        assert!(!SessionScope::Online.includes(SessionKind::Offline));
        assert!(SessionScope::All.includes(SessionKind::Offline));
    }
}
