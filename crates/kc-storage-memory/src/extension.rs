use async_trait::async_trait;
use kc_model::{
    EntityKind, ExtensionModule, ModuleHash, ProviderId, RealmContext, RealmExtension, RealmId,
    Timestamp,
};
use kc_storage::vocabulary::field;
use kc_storage::{ExtensionRepository, StorageError, StorageResult};

use crate::state::{TenantState, ensure, existing, inserted, sorted_by};
use crate::transaction::MemoryTenantTransaction;

const KIND: EntityKind = EntityKind::Extension;

impl TenantState {
    fn check_extension(&self, extension: &RealmExtension) -> StorageResult<()> {
        self.require_realm(KIND, extension.realm_id)?;
        ensure(
            self.extension_modules
                .contains_key(&(extension.realm_id, extension.module.clone())),
            || {
                StorageError::invalid_reference(
                    KIND,
                    EntityKind::ExtensionModule,
                    &extension.module,
                )
            },
        )?;
        ensure(
            !self.extensions.values().any(|other| {
                other.realm_id == extension.realm_id
                    && other.name == extension.name
                    && other.id != extension.id
            }),
            || StorageError::duplicate(KIND, field::NAME, &extension.name),
        )
    }

    fn created_extension(
        &self,
        extension: RealmExtension,
    ) -> StorageResult<(Self, RealmExtension)> {
        self.check_extension(&extension)?;
        let extensions = inserted(&self.extensions, extension.id, extension.clone())?;
        Ok((
            Self {
                extensions,
                ..self.clone()
            },
            extension,
        ))
    }

    fn updated_extension(
        &self,
        extension: RealmExtension,
    ) -> StorageResult<(Self, RealmExtension)> {
        existing(&self.extensions, extension.realm_id, &extension.id)?;
        self.check_extension(&extension)?;
        Ok((
            Self {
                extensions: self.extensions.update(extension.id, extension.clone()),
                ..self.clone()
            }
            .pruned(),
            extension,
        ))
    }

    fn without_extension(&self, realm: RealmId, name: &ProviderId) -> Option<Self> {
        self.extension(realm, name).map(|found| {
            Self {
                extensions: self.extensions.without(&found.id),
                ..self.clone()
            }
            .pruned()
        })
    }

    fn with_module(&self, module: ExtensionModule) -> Self {
        let key = (module.realm_id, module.hash.clone());
        if self.extension_modules.contains_key(&key) {
            self.clone()
        } else {
            Self {
                extension_modules: self.extension_modules.update(key, module),
                ..self.clone()
            }
        }
    }

    /// Without the unused modules of `realm` stored before `stored_before`, and how many those
    /// were.
    fn without_unused_modules(&self, realm: RealmId, stored_before: Timestamp) -> (Self, u64) {
        let unused = |(module_realm, hash): &(RealmId, ModuleHash), module: &ExtensionModule| {
            *module_realm == realm
                && module.created_at < stored_before
                && !self
                    .extensions
                    .values()
                    .any(|e| e.realm_id == realm && &e.module == hash)
        };
        let kept: imbl::OrdMap<(RealmId, ModuleHash), ExtensionModule> = self
            .extension_modules
            .iter()
            .filter(|(key, module)| !unused(key, module))
            .map(|(key, module)| (key.clone(), module.clone()))
            .collect();
        let deleted = self.extension_modules.len().saturating_sub(kept.len());
        (
            Self {
                extension_modules: kept,
                ..self.clone()
            },
            u64::try_from(deleted).unwrap_or(u64::MAX),
        )
    }

    fn extension(&self, realm: RealmId, name: &ProviderId) -> Option<&RealmExtension> {
        self.extensions
            .values()
            .find(|extension| extension.realm_id == realm && &extension.name == name)
    }
}

#[async_trait]
impl ExtensionRepository for MemoryTenantTransaction {
    async fn create(&self, extension: RealmExtension) -> StorageResult<RealmExtension> {
        let extension = self.owned(extension)?;
        self.write(|state| state.created_extension(extension.clone()))
    }

    async fn get_by_name(
        &self,
        realm: RealmContext,
        name: &ProviderId,
    ) -> StorageResult<Option<RealmExtension>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| state.extension(realm, name).cloned()))
    }

    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<RealmExtension>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let found = state
                .extensions
                .values()
                .filter(|extension| extension.realm_id == realm);
            sorted_by(found, |extension| &extension.name)
                .cloned()
                .collect()
        }))
    }

    async fn count(&self, realm: RealmContext) -> StorageResult<u64> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            let held = state
                .extensions
                .values()
                .filter(|extension| extension.realm_id == realm)
                .count();
            u64::try_from(held).unwrap_or(u64::MAX)
        }))
    }

    async fn update(&self, extension: RealmExtension) -> StorageResult<RealmExtension> {
        let extension = self.owned(extension)?;
        self.write(|state| state.updated_extension(extension.clone()))
    }

    async fn delete(&self, realm: RealmContext, name: &ProviderId) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_extension(realm, name))
    }

    async fn put_module(&self, module: ExtensionModule) -> StorageResult<()> {
        let module = self.owned(module)?;
        self.write(|state| {
            state.require_realm(EntityKind::ExtensionModule, module.realm_id)?;
            Ok((state.with_module(module.clone()), ()))
        })
    }

    async fn get_module(
        &self,
        realm: RealmContext,
        hash: &ModuleHash,
    ) -> StorageResult<Option<ExtensionModule>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| state.extension_modules.get(&(realm, hash.clone())).cloned()))
    }

    async fn module_bytes(&self, realm: RealmContext) -> StorageResult<u64> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .extension_modules
                .iter()
                .filter(|((module_realm, _), _)| *module_realm == realm)
                .map(|(_, module)| u64::try_from(module.bytes.len()).unwrap_or(u64::MAX))
                .fold(0_u64, u64::saturating_add)
        }))
    }

    async fn delete_unused_modules(
        &self,
        realm: RealmContext,
        stored_before: Timestamp,
    ) -> StorageResult<u64> {
        let realm = self.scope(realm)?;
        self.write(|state| Ok(state.without_unused_modules(realm, stored_before)))
    }
}
