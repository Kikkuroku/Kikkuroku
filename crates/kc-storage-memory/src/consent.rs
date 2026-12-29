use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_model::{ClientId, EntityKind, RealmContext, RealmId, UserConsent, UserId};
use kc_storage::grouped_by;
use kc_storage::vocabulary::field;
use kc_storage::vocabulary::separator::COMPOSITE_ID;
use kc_storage::{StorageError, StorageResult, UserConsentRepository};

use crate::state::{TenantState, ensure, in_realm, require, require_all};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn check_consent(&self, consent: &UserConsent) -> StorageResult<()> {
        let (kind, realm) = (EntityKind::UserConsent, consent.realm_id);
        self.require_realm(kind, realm)?;
        require(&self.users, kind, realm, &consent.user_id)?;
        require(&self.clients, kind, realm, &consent.client_id)?;
        require_all(&self.client_scopes, kind, realm, &consent.scopes)
    }

    fn created_consent(&self, consent: UserConsent) -> StorageResult<(Self, UserConsent)> {
        self.check_consent(&consent)?;
        let key = (consent.user_id, consent.client_id);
        ensure(!self.consents.contains_key(&key), || {
            StorageError::duplicate(EntityKind::UserConsent, field::CLIENT, consent.client_id)
        })?;
        Ok((
            Self {
                consents: self.consents.update(key, consent.clone()),
                ..self.clone()
            },
            consent,
        ))
    }

    fn updated_consent(&self, consent: UserConsent) -> StorageResult<(Self, UserConsent)> {
        let key = (consent.user_id, consent.client_id);
        in_realm(&self.consents, consent.realm_id, &key).ok_or_else(|| {
            StorageError::not_found(
                EntityKind::UserConsent,
                format!("{}{COMPOSITE_ID}{}", consent.user_id, consent.client_id),
            )
        })?;
        self.check_consent(&consent)?;
        Ok((
            Self {
                consents: self.consents.update(key, consent.clone()),
                ..self.clone()
            },
            consent,
        ))
    }

    fn without_consent(&self, realm: RealmId, user: UserId, client: ClientId) -> Option<Self> {
        in_realm(&self.consents, realm, &(user, client)).map(|_| Self {
            consents: self.consents.without(&(user, client)),
            ..self.clone()
        })
    }
}

#[async_trait]
impl UserConsentRepository for MemoryTenantTransaction {
    async fn create(&self, consent: UserConsent) -> StorageResult<UserConsent> {
        let consent = self.owned(consent)?;
        self.write(|state| state.created_consent(consent.clone()))
    }

    async fn get(
        &self,
        realm: RealmContext,
        user: UserId,
        client: ClientId,
    ) -> StorageResult<Option<UserConsent>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.consents, realm, &(user, client)).cloned()))
    }

    async fn list_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<UserConsent>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .consents
                .values()
                .filter(|c| c.realm_id == realm && c.user_id == user)
                .cloned()
                .collect()
        }))
    }

    async fn list_for_users(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, Vec<UserConsent>>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let owned = state
                .consents
                .values()
                .filter(|owned| owned.realm_id == realm && users.contains(&owned.user_id));
            grouped_by(owned.cloned(), |owned| owned.user_id)
        }))
    }

    async fn update(&self, consent: UserConsent) -> StorageResult<UserConsent> {
        let consent = self.owned(consent)?;
        self.write(|state| state.updated_consent(consent.clone()))
    }

    async fn delete(
        &self,
        realm: RealmContext,
        user: UserId,
        client: ClientId,
    ) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_consent(realm, user, client))
    }
}
