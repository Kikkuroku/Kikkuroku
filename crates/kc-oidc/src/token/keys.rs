use std::sync::Arc;

use async_trait::async_trait;
use kc_crypto::KeyRing;
use kc_model::RealmContext;
use kc_storage::TenantTransaction;

use crate::error::OAuthResult;

/// Where a realm's loaded keys come from.
#[async_trait]
pub trait KeySource: Send + Sync {
    async fn key_ring(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
    ) -> OAuthResult<Arc<KeyRing>>;
}

/// Loads and parses the realm's keys on every call.
#[derive(Debug, Clone, Copy, Default)]
pub struct StoredKeys;

#[async_trait]
impl KeySource for StoredKeys {
    async fn key_ring(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
    ) -> OAuthResult<Arc<KeyRing>> {
        let keys = tx.keys().list(realm).await?;
        Ok(Arc::new(KeyRing::load(&keys)?))
    }
}
