use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use kc_model::{
    Alias, EntityKind, FederatedIdentity, GrantOwner, IdentityProvider, IdentityProviderId,
    IdentityProviderMapper, IdentityProviderMapperId, RealmContext, RealmId, UserId,
};
use kc_storage::grouped_by;
use kc_storage::vocabulary::field;
use kc_storage::vocabulary::separator::COMPOSITE_ID;
use kc_storage::{
    FederatedIdentityRepository, IdentityProviderMapperRepository, IdentityProviderRepository,
    Page, StorageError, StorageResult,
};

use crate::state::{
    TenantState, count, ensure, existing, in_realm, inserted, require, require_all, search_matches,
    sorted_by,
};
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn check_identity_provider(&self, provider: &IdentityProvider) -> StorageResult<()> {
        let (kind, realm) = (EntityKind::IdentityProvider, provider.realm_id);
        self.require_realm(kind, realm)?;
        ensure(
            !self
                .identity_providers
                .values()
                .any(|p| p.realm_id == realm && p.id != provider.id && p.alias == provider.alias),
            || StorageError::duplicate(kind, field::ALIAS, &provider.alias),
        )?;
        require_all(
            &self.flows,
            kind,
            realm,
            provider
                .first_broker_login_flow
                .iter()
                .chain(&provider.post_broker_login_flow),
        )
    }

    fn alias_in_use(&self, realm: RealmId, alias: &Alias) -> bool {
        let owns = |user: &UserId, owner: &GrantOwner| {
            matches!(owner, GrantOwner::IdentityProvider { alias: owning } if owning == alias)
                && self
                    .users
                    .get(user)
                    .is_some_and(|user| user.realm_id == realm)
        };
        self.identity_provider_mappers
            .values()
            .any(|m| m.realm_id == realm && &m.identity_provider == alias)
            || self
                .federated_identities
                .values()
                .any(|fi| fi.realm_id == realm && &fi.identity_provider == alias)
            || self
                .role_owners
                .iter()
                .any(|((user, _), owner)| owns(user, owner))
            || self
                .membership_owners
                .iter()
                .any(|((user, _), owner)| owns(user, owner))
    }

    fn created_identity_provider(
        &self,
        provider: IdentityProvider,
    ) -> StorageResult<(Self, IdentityProvider)> {
        self.check_identity_provider(&provider)?;
        let identity_providers = inserted(&self.identity_providers, provider.id, provider.clone())?;
        Ok((
            Self {
                identity_providers,
                ..self.clone()
            },
            provider,
        ))
    }

    fn updated_identity_provider(
        &self,
        provider: IdentityProvider,
    ) -> StorageResult<(Self, IdentityProvider)> {
        let stored = existing(&self.identity_providers, provider.realm_id, &provider.id)?;
        ensure(
            stored.alias == provider.alias || !self.alias_in_use(provider.realm_id, &stored.alias),
            || {
                StorageError::constraint(
                    EntityKind::IdentityProvider,
                    "the alias cannot change while mappers, federated identities or grants use it",
                )
            },
        )?;
        self.check_identity_provider(&provider)?;
        let identity_providers = self
            .identity_providers
            .update(provider.id, provider.clone());
        Ok((
            Self {
                identity_providers,
                ..self.clone()
            },
            provider,
        ))
    }

    fn without_identity_provider(&self, realm: RealmId, id: IdentityProviderId) -> Option<Self> {
        in_realm(&self.identity_providers, realm, &id).map(|_| {
            Self {
                identity_providers: self.identity_providers.without(&id),
                ..self.clone()
            }
            .pruned()
        })
    }

    fn check_mapper(&self, mapper: &IdentityProviderMapper) -> StorageResult<()> {
        let (kind, realm) = (EntityKind::IdentityProviderMapper, mapper.realm_id);
        self.require_realm(kind, realm)?;
        ensure(
            !self.identity_provider_mappers.values().any(|m| {
                m.realm_id == realm
                    && m.id != mapper.id
                    && m.identity_provider == mapper.identity_provider
                    && m.name == mapper.name
            }),
            || StorageError::duplicate(kind, field::NAME, &mapper.name),
        )?;
        ensure(
            self.has_identity_provider(realm, &mapper.identity_provider),
            || {
                StorageError::invalid_reference(
                    kind,
                    EntityKind::IdentityProvider,
                    &mapper.identity_provider,
                )
            },
        )
    }

    fn created_mapper(
        &self,
        mapper: IdentityProviderMapper,
    ) -> StorageResult<(Self, IdentityProviderMapper)> {
        self.check_mapper(&mapper)?;
        let identity_provider_mappers =
            inserted(&self.identity_provider_mappers, mapper.id, mapper.clone())?;
        Ok((
            Self {
                identity_provider_mappers,
                ..self.clone()
            },
            mapper,
        ))
    }

    fn updated_mapper(
        &self,
        mapper: IdentityProviderMapper,
    ) -> StorageResult<(Self, IdentityProviderMapper)> {
        existing(&self.identity_provider_mappers, mapper.realm_id, &mapper.id)?;
        self.check_mapper(&mapper)?;
        let identity_provider_mappers = self
            .identity_provider_mappers
            .update(mapper.id, mapper.clone());
        Ok((
            Self {
                identity_provider_mappers,
                ..self.clone()
            },
            mapper,
        ))
    }

    fn without_mapper(&self, realm: RealmId, id: IdentityProviderMapperId) -> Option<Self> {
        in_realm(&self.identity_provider_mappers, realm, &id).map(|_| Self {
            identity_provider_mappers: self.identity_provider_mappers.without(&id),
            ..self.clone()
        })
    }

    fn check_federated_identity(&self, identity: &FederatedIdentity) -> StorageResult<()> {
        let (kind, realm) = (EntityKind::FederatedIdentity, identity.realm_id);
        self.require_realm(kind, realm)?;
        require(&self.users, kind, realm, &identity.user_id)?;
        ensure(
            self.has_identity_provider(realm, &identity.identity_provider),
            || {
                StorageError::invalid_reference(
                    kind,
                    EntityKind::IdentityProvider,
                    &identity.identity_provider,
                )
            },
        )?;
        ensure(
            !self.federated_identities.values().any(|fi| {
                fi.realm_id == realm
                    && fi.user_id != identity.user_id
                    && fi.identity_provider == identity.identity_provider
                    && fi.subject == identity.subject
            }),
            || StorageError::duplicate(kind, field::SUBJECT, &identity.subject),
        )
    }

    fn created_federated_identity(
        &self,
        identity: FederatedIdentity,
    ) -> StorageResult<(Self, FederatedIdentity)> {
        self.check_federated_identity(&identity)?;
        let key = (identity.user_id, identity.identity_provider.clone());
        ensure(!self.federated_identities.contains_key(&key), || {
            StorageError::duplicate(
                EntityKind::FederatedIdentity,
                field::IDENTITY_PROVIDER,
                &identity.identity_provider,
            )
        })?;
        let federated_identities = self.federated_identities.update(key, identity.clone());
        Ok((
            Self {
                federated_identities,
                ..self.clone()
            },
            identity,
        ))
    }

    fn updated_federated_identity(
        &self,
        identity: FederatedIdentity,
    ) -> StorageResult<(Self, FederatedIdentity)> {
        let key = (identity.user_id, identity.identity_provider.clone());
        in_realm(&self.federated_identities, identity.realm_id, &key).ok_or_else(|| {
            StorageError::not_found(
                EntityKind::FederatedIdentity,
                format!(
                    "{}{COMPOSITE_ID}{}",
                    identity.user_id, identity.identity_provider
                ),
            )
        })?;
        self.check_federated_identity(&identity)?;
        let federated_identities = self.federated_identities.update(key, identity.clone());
        Ok((
            Self {
                federated_identities,
                ..self.clone()
            },
            identity,
        ))
    }

    fn without_federated_identity(
        &self,
        realm: RealmId,
        user: UserId,
        provider: &Alias,
    ) -> Option<Self> {
        let key = (user, provider.clone());
        in_realm(&self.federated_identities, realm, &key).map(|_| Self {
            federated_identities: self.federated_identities.without(&key),
            ..self.clone()
        })
    }
}

#[async_trait]
impl IdentityProviderRepository for MemoryTenantTransaction {
    async fn create(&self, provider: IdentityProvider) -> StorageResult<IdentityProvider> {
        let provider = self.owned(provider)?;
        self.write(|state| state.created_identity_provider(provider.clone()))
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: IdentityProviderId,
    ) -> StorageResult<Option<IdentityProvider>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.identity_providers, realm, &id).cloned()))
    }

    async fn get_by_alias(
        &self,
        realm: RealmContext,
        alias: &Alias,
    ) -> StorageResult<Option<IdentityProvider>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .identity_providers
                .values()
                .find(|p| p.realm_id == realm && &p.alias == alias)
                .cloned()
        }))
    }

    async fn list(
        &self,
        realm: RealmContext,
        search: Option<&str>,
        page: Page,
    ) -> StorageResult<Vec<IdentityProvider>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state.identity_providers.values().filter(|p| {
                p.realm_id == realm
                    && search_matches(
                        search,
                        [p.alias.as_str()]
                            .into_iter()
                            .chain(p.display_name.as_deref()),
                    )
            });
            page.apply(sorted_by(found, |p| &p.alias))
                .cloned()
                .collect()
        }))
    }

    async fn count(&self, realm: RealmContext) -> StorageResult<u64> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            count(
                state
                    .identity_providers
                    .values()
                    .filter(|p| p.realm_id == realm),
            )
        }))
    }

    async fn update(&self, provider: IdentityProvider) -> StorageResult<IdentityProvider> {
        let provider = self.owned(provider)?;
        self.write(|state| state.updated_identity_provider(provider.clone()))
    }

    async fn delete(&self, realm: RealmContext, id: IdentityProviderId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_identity_provider(realm, id))
    }
}

#[async_trait]
impl IdentityProviderMapperRepository for MemoryTenantTransaction {
    async fn create(
        &self,
        mapper: IdentityProviderMapper,
    ) -> StorageResult<IdentityProviderMapper> {
        let mapper = self.owned(mapper)?;
        self.write(|state| state.created_mapper(mapper.clone()))
    }

    async fn get(
        &self,
        realm: RealmContext,
        id: IdentityProviderMapperId,
    ) -> StorageResult<Option<IdentityProviderMapper>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| in_realm(&state.identity_provider_mappers, realm, &id).cloned()))
    }

    async fn list_for_provider(
        &self,
        realm: RealmContext,
        provider: &Alias,
    ) -> StorageResult<Vec<IdentityProviderMapper>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state
                .identity_provider_mappers
                .values()
                .filter(|m| m.realm_id == realm && &m.identity_provider == provider);
            sorted_by(found, |m| &m.name).cloned().collect()
        }))
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<IdentityProviderMapper>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state
                .identity_provider_mappers
                .values()
                .filter(|m| m.realm_id == realm);
            sorted_by(found, |m| (&m.identity_provider, &m.name))
                .cloned()
                .collect()
        }))
    }

    async fn update(
        &self,
        mapper: IdentityProviderMapper,
    ) -> StorageResult<IdentityProviderMapper> {
        let mapper = self.owned(mapper)?;
        self.write(|state| state.updated_mapper(mapper.clone()))
    }

    async fn delete(
        &self,
        realm: RealmContext,
        id: IdentityProviderMapperId,
    ) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_mapper(realm, id))
    }
}

#[async_trait]
impl FederatedIdentityRepository for MemoryTenantTransaction {
    async fn create(&self, identity: FederatedIdentity) -> StorageResult<FederatedIdentity> {
        let identity = self.owned(identity)?;
        self.write(|state| state.created_federated_identity(identity.clone()))
    }

    async fn get(
        &self,
        realm: RealmContext,
        user: UserId,
        provider: &Alias,
    ) -> StorageResult<Option<FederatedIdentity>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            in_realm(
                &state.federated_identities,
                realm,
                &(user, provider.clone()),
            )
            .cloned()
        }))
    }

    async fn get_by_subject(
        &self,
        realm: RealmContext,
        provider: &Alias,
        subject: &str,
    ) -> StorageResult<Option<FederatedIdentity>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .federated_identities
                .values()
                .find(|fi| {
                    fi.realm_id == realm
                        && &fi.identity_provider == provider
                        && fi.subject == subject
                })
                .cloned()
        }))
    }

    async fn list_for_user(
        &self,
        realm: RealmContext,
        user: UserId,
    ) -> StorageResult<Vec<FederatedIdentity>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let linked = state
                .federated_identities
                .values()
                .filter(|fi| fi.realm_id == realm && fi.user_id == user);
            sorted_by(linked, |fi| &fi.identity_provider)
                .cloned()
                .collect()
        }))
    }

    async fn list_for_users(
        &self,
        realm: RealmContext,
        users: &BTreeSet<UserId>,
    ) -> StorageResult<BTreeMap<UserId, Vec<FederatedIdentity>>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let owned = state
                .federated_identities
                .values()
                .filter(|owned| owned.realm_id == realm && users.contains(&owned.user_id));
            grouped_by(
                sorted_by(owned, |link| &link.identity_provider).cloned(),
                |owned| owned.user_id,
            )
        }))
    }

    async fn update(&self, identity: FederatedIdentity) -> StorageResult<FederatedIdentity> {
        let identity = self.owned(identity)?;
        self.write(|state| state.updated_federated_identity(identity.clone()))
    }

    async fn delete(
        &self,
        realm: RealmContext,
        user: UserId,
        provider: &Alias,
    ) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_federated_identity(realm, user, provider))
    }
}
