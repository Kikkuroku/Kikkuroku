use async_trait::async_trait;
use kc_model::{ExtensionModule, ModuleHash, ProviderId, RealmContext, RealmExtension, Timestamp};

use crate::error::StorageResult;

/// The WebAssembly components installed in a realm, and their modules, stored once per realm
/// under their hash. A module no installation of its realm runs is deleted with the last one
/// that ran it.
#[async_trait]
pub trait ExtensionRepository: Send + Sync {
    /// A name the realm holds already is a `Duplicate`; a module the realm does not hold is an
    /// `InvalidReference`.
    async fn create(&self, extension: RealmExtension) -> StorageResult<RealmExtension>;
    async fn get_by_name(
        &self,
        realm: RealmContext,
        name: &ProviderId,
    ) -> StorageResult<Option<RealmExtension>>;
    /// Sorted by name.
    async fn list(&self, realm: RealmContext) -> StorageResult<Vec<RealmExtension>>;
    /// How many components the realm has installed, read from storage (never a cache).
    async fn count(&self, realm: RealmContext) -> StorageResult<u64>;
    /// Replaces the extension of its id; a module the realm does not hold is an
    /// `InvalidReference`.
    async fn update(&self, extension: RealmExtension) -> StorageResult<RealmExtension>;
    async fn delete(&self, realm: RealmContext, name: &ProviderId) -> StorageResult<bool>;
    /// Stores `module` unless the realm holds a module of its hash already.
    async fn put_module(&self, module: ExtensionModule) -> StorageResult<()>;
    async fn get_module(
        &self,
        realm: RealmContext,
        hash: &ModuleHash,
    ) -> StorageResult<Option<ExtensionModule>>;
    /// The total size of the modules the realm stores, in bytes, read from storage (never a
    /// cache).
    async fn module_bytes(&self, realm: RealmContext) -> StorageResult<u64>;
    /// Deletes the modules of `realm` stored before `stored_before` that no installation runs:
    /// uploaded, but never installed. How many it deleted.
    async fn delete_unused_modules(
        &self,
        realm: RealmContext,
        stored_before: Timestamp,
    ) -> StorageResult<u64>;
}
