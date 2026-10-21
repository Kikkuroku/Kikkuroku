use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_crypto::KeyRing;
use kc_model::{RealmContext, RealmId, RealmKey, TenantId};
use kc_oidc::{KeySource, OAuthResult, Reason};
use kc_storage::TenantTransaction;
use moka::sync::Cache;

/// Key rings parsed once per key set: the stored keys are read on every call (cheap behind
/// the configuration cache) and the ring is rebuilt only when they changed.
#[derive(Clone)]
pub struct CachedKeys {
    rings: Cache<(TenantId, RealmId), Arc<Loaded>>,
}

struct Loaded {
    keys: Vec<RealmKey>,
    ring: Arc<KeyRing>,
}

impl CachedKeys {
    pub fn new(capacity: u64) -> Self {
        Self {
            rings: Cache::new(capacity),
        }
    }
}

#[async_trait]
impl KeySource for CachedKeys {
    async fn key_ring(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
    ) -> OAuthResult<Arc<KeyRing>> {
        let id = (realm.tenant_id(), realm.realm_id());
        let keys = tx.keys().list(realm).await?;
        if let Some(loaded) = self.rings.get(&id).filter(|loaded| loaded.keys == keys) {
            return Ok(Arc::clone(&loaded.ring));
        }
        let parsed = keys.clone();
        let ring = tokio::task::spawn_blocking(move || KeyRing::load(&parsed))
            .await
            .map_err(|_| Reason::Internal)??;
        let ring = Arc::new(ring);
        self.rings.insert(
            id,
            Arc::new(Loaded {
                keys,
                ring: Arc::clone(&ring),
            }),
        );
        Ok(ring)
    }
}

impl fmt::Debug for CachedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedKeys")
            .field("entries", &self.rings.entry_count())
            .finish()
    }
}
