use async_trait::async_trait;
use kc_model::{
    ClientId, ClientSession, EntityKind, RealmContext, RealmId, SessionKind, Timestamp, UserId,
    UserSession, UserSessionId,
};
use kc_storage::{
    ClientSessionRepository, Page, Position, SessionQuery, StorageError, StorageResult,
    UserSessionRepository,
};

use crate::state::{
    TenantState, count, ensure, existing, in_realm, inserted, keep, require, sorted_by,
};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    /// Whether `session` has a live client session of `client`.
    fn takes_part(&self, session: UserSessionId, client: ClientId, now: Timestamp) -> bool {
        self.client_sessions
            .get(&(session, client))
            .is_some_and(|part| now < part.expires_at)
    }

    fn session_matches(&self, session: &UserSession, query: &SessionQuery, now: Timestamp) -> bool {
        query.user.is_none_or(|user| session.user_id == user)
            && query.kind.is_none_or(|kind| session.kind == kind)
            && query
                .client
                .is_none_or(|client| self.takes_part(session.id, client, now))
            && query
                .after
                .is_none_or(|after| Position::from((session.started_at, session.id)) > after)
            && query.broker.as_ref().is_none_or(|broker| {
                session
                    .broker
                    .as_ref()
                    .is_some_and(|found| broker.matches(found))
            })
    }

    fn live_user_session(
        &self,
        realm: RealmId,
        id: UserSessionId,
        now: Timestamp,
    ) -> Option<&UserSession> {
        in_realm(&self.user_sessions, realm, &id).filter(|session| !session.is_expired(now))
    }

    fn created_user_session(&self, session: UserSession) -> StorageResult<(Self, UserSession)> {
        let (kind, realm) = (EntityKind::UserSession, session.realm_id);
        self.require_realm(kind, realm)?;
        require(&self.users, kind, realm, &session.user_id)?;
        let user_sessions = inserted(&self.user_sessions, session.id, session.clone())?;
        Ok((
            Self {
                user_sessions,
                ..self.clone()
            },
            session,
        ))
    }

    fn updated_user_session(&self, session: UserSession) -> StorageResult<(Self, UserSession)> {
        let stored = existing(&self.user_sessions, session.realm_id, &session.id)?;
        ensure(stored.user_id == session.user_id, || {
            StorageError::constraint(
                EntityKind::UserSession,
                "the user of a session cannot change",
            )
        })?;
        Ok((
            Self {
                user_sessions: self.user_sessions.update(session.id, session.clone()),
                ..self.clone()
            },
            session,
        ))
    }

    fn without_user_sessions(&self, doomed: impl Fn(&UserSession) -> bool) -> (Option<Self>, u64) {
        let user_sessions = keep(&self.user_sessions, |_, session| !doomed(session));
        let removed = count(
            self.user_sessions
                .keys()
                .filter(|id| !user_sessions.contains_key(*id)),
        );
        let client_sessions = keep(&self.client_sessions, |(user_session, _), _| {
            user_sessions.contains_key(user_session)
        });
        (
            (removed > 0).then(|| Self {
                user_sessions,
                client_sessions,
                ..self.clone()
            }),
            removed,
        )
    }

    fn purged_sessions(&self, now: Timestamp) -> (Option<Self>, u64) {
        let user_sessions = keep(&self.user_sessions, |_, session| !session.is_expired(now));
        let client_sessions = keep(&self.client_sessions, |(user_session, _), session| {
            user_sessions.contains_key(user_session) && now < session.expires_at
        });
        let purged = count(
            self.user_sessions
                .keys()
                .filter(|id| !user_sessions.contains_key(*id)),
        );
        let changed = purged > 0 || client_sessions.len() != self.client_sessions.len();
        (
            changed.then(|| Self {
                user_sessions,
                client_sessions,
                ..self.clone()
            }),
            purged,
        )
    }

    fn with_client_session(&self, session: ClientSession) -> StorageResult<(Self, ClientSession)> {
        let (kind, realm) = (EntityKind::ClientSession, session.realm_id);
        self.require_realm(kind, realm)?;
        require(&self.user_sessions, kind, realm, &session.user_session_id)?;
        require(&self.clients, kind, realm, &session.client_id)?;
        let client_sessions = self.client_sessions.update(
            (session.user_session_id, session.client_id),
            session.clone(),
        );
        Ok((
            Self {
                client_sessions,
                ..self.clone()
            },
            session,
        ))
    }

    fn live_client_session(
        &self,
        realm: RealmId,
        user_session: UserSessionId,
        client: ClientId,
        now: Timestamp,
    ) -> Option<&ClientSession> {
        self.live_user_session(realm, user_session, now)
            .and(self.client_sessions.get(&(user_session, client)))
            .filter(|session| now < session.expires_at)
    }

    fn without_client_session(
        &self,
        realm: RealmId,
        user_session: UserSessionId,
        client: ClientId,
    ) -> Option<Self> {
        let key = (user_session, client);
        in_realm(&self.client_sessions, realm, &key).map(|_| Self {
            client_sessions: self.client_sessions.without(&key),
            ..self.clone()
        })
    }
}

#[async_trait]
impl UserSessionRepository for MemoryTenantTransaction {
    async fn create(&self, session: UserSession) -> StorageResult<UserSession> {
        let session = self.owned(session)?;
        self.write(|state| state.created_user_session(session.clone()))
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: UserSessionId,
        now: Timestamp,
    ) -> StorageResult<Option<UserSession>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| state.live_user_session(realm, id, now).cloned()))
    }

    async fn list_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
        now: Timestamp,
    ) -> StorageResult<Vec<UserSession>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let live = state
                .user_sessions
                .values()
                .filter(|s| s.realm_id == realm && s.user_id == user && !s.is_expired(now));
            sorted_by(live, |s| s.started_at).cloned().collect()
        }))
    }

    async fn list(
        &self,
        realm: RealmContext,
        query: &SessionQuery,
        page: Page,
        now: Timestamp,
    ) -> StorageResult<Vec<UserSession>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state.user_sessions.values().filter(|s| {
                s.realm_id == realm && !s.is_expired(now) && state.session_matches(s, query, now)
            });
            page.apply(sorted_by(found, |s| (s.started_at, s.id)))
                .cloned()
                .collect()
        }))
    }

    async fn count(
        &self,
        realm: RealmContext,
        query: &SessionQuery,
        now: Timestamp,
    ) -> StorageResult<u64> {
        let query = SessionQuery {
            after: None,
            ..query.clone()
        };
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            count(state.user_sessions.values().filter(|s| {
                s.realm_id == realm && !s.is_expired(now) && state.session_matches(s, &query, now)
            }))
        }))
    }

    async fn update(&self, session: UserSession) -> StorageResult<UserSession> {
        let session = self.owned(session)?;
        self.write(|state| state.updated_user_session(session.clone()))
    }

    async fn delete(&self, realm: RealmContext, id: UserSessionId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.apply(|state| {
            let (next, removed) =
                state.without_user_sessions(|s| s.realm_id == realm && s.id == id);
            Ok((next, removed > 0))
        })
    }

    async fn delete_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
        kind: Option<SessionKind>,
    ) -> StorageResult<u64> {
        let realm = self.scope(realm)?;
        self.apply(|state| {
            Ok(state.without_user_sessions(|s| {
                s.realm_id == realm && s.user_id == user && kind.is_none_or(|kind| s.kind == kind)
            }))
        })
    }

    async fn purge(&self, now: Timestamp) -> StorageResult<u64> {
        self.apply(|state| Ok(state.purged_sessions(now)))
    }
}

#[async_trait]
impl ClientSessionRepository for MemoryTenantTransaction {
    async fn put(&self, session: ClientSession) -> StorageResult<ClientSession> {
        let session = self.owned(session)?;
        self.write(|state| state.with_client_session(session.clone()))
    }

    async fn get(
        &self,
        realm: RealmContext,
        user_session: UserSessionId,
        client: ClientId,
        now: Timestamp,
    ) -> StorageResult<Option<ClientSession>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .live_client_session(realm, user_session, client, now)
                .cloned()
        }))
    }

    async fn list_for_session(
        &self,
        realm: RealmContext,
        user_session: UserSessionId,
        now: Timestamp,
    ) -> StorageResult<Vec<ClientSession>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .live_user_session(realm, user_session, now)
                .into_iter()
                .flat_map(|_| state.client_sessions.iter())
                .filter(|((session, _), client_session)| {
                    *session == user_session && now < client_session.expires_at
                })
                .map(|(_, client_session)| client_session.clone())
                .collect()
        }))
    }

    async fn delete(
        &self,
        realm: RealmContext,
        user_session: UserSessionId,
        client: ClientId,
    ) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_client_session(realm, user_session, client))
    }
}
