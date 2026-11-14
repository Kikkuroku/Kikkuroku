use async_trait::async_trait;
use kc_model::{
    AuthenticationSession, AuthenticationSessionId, EntityKind, RealmContext, RealmId, Timestamp,
};
use kc_storage::{AuthenticationSessionRepository, StorageError, StorageResult};

use crate::state::{TenantState, count, ensure, existing, in_realm, inserted, keep, require};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn check_authentication_session(&self, session: &AuthenticationSession) -> StorageResult<()> {
        let (kind, realm) = (EntityKind::AuthenticationSession, session.realm_id);
        self.require_realm(kind, realm)?;
        require(&self.clients, kind, realm, &session.client_id)?;
        session
            .user_id
            .iter()
            .try_for_each(|user| require(&self.users, kind, realm, user))
    }

    fn created_authentication_session(
        &self,
        session: AuthenticationSession,
    ) -> StorageResult<(Self, AuthenticationSession)> {
        self.check_authentication_session(&session)?;
        let authentication_sessions =
            inserted(&self.authentication_sessions, session.id, session.clone())?;
        Ok((
            Self {
                authentication_sessions,
                ..self.clone()
            },
            session,
        ))
    }

    fn updated_authentication_session(
        &self,
        session: AuthenticationSession,
    ) -> StorageResult<(Self, AuthenticationSession)> {
        let kind = EntityKind::AuthenticationSession;
        let stored = existing(&self.authentication_sessions, session.realm_id, &session.id)?;
        ensure(stored.client_id == session.client_id, || {
            StorageError::constraint(
                kind,
                "the client of an authentication session cannot change",
            )
        })?;
        ensure(stored.version == session.version, || {
            StorageError::stale_version(kind, session.id)
        })?;
        self.check_authentication_session(&session)?;
        let updated = AuthenticationSession {
            version: session.version.saturating_add(1),
            ..session
        };
        let authentication_sessions = self
            .authentication_sessions
            .update(updated.id, updated.clone());
        Ok((
            Self {
                authentication_sessions,
                ..self.clone()
            },
            updated,
        ))
    }

    fn without_authentication_session(
        &self,
        realm: RealmId,
        id: AuthenticationSessionId,
    ) -> Option<Self> {
        in_realm(&self.authentication_sessions, realm, &id).map(|_| Self {
            authentication_sessions: self.authentication_sessions.without(&id),
            ..self.clone()
        })
    }

    fn purged_authentication_sessions(&self, now: Timestamp) -> (Option<Self>, u64) {
        let live = keep(&self.authentication_sessions, |_, session| {
            !session.is_expired(now)
        });
        let purged = count(
            self.authentication_sessions
                .keys()
                .filter(|id| !live.contains_key(*id)),
        );
        (
            (purged > 0).then(|| Self {
                authentication_sessions: live,
                ..self.clone()
            }),
            purged,
        )
    }
}

#[async_trait]
impl AuthenticationSessionRepository for MemoryTenantTransaction {
    async fn create(&self, session: AuthenticationSession) -> StorageResult<AuthenticationSession> {
        let session = self.owned(session)?;
        self.write(|state| state.created_authentication_session(session.clone()))
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: AuthenticationSessionId,
        now: Timestamp,
    ) -> StorageResult<Option<AuthenticationSession>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            in_realm(&state.authentication_sessions, realm, &id)
                .filter(|session| !session.is_expired(now))
                .cloned()
        }))
    }

    async fn update(&self, session: AuthenticationSession) -> StorageResult<AuthenticationSession> {
        let session = self.owned(session)?;
        self.write(|state| state.updated_authentication_session(session.clone()))
    }

    async fn delete(
        &self,
        realm: RealmContext,
        id: AuthenticationSessionId,
    ) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_authentication_session(realm, id))
    }

    async fn purge(&self, now: Timestamp) -> StorageResult<u64> {
        self.apply(|state| Ok(state.purged_authentication_sessions(now)))
    }
}
