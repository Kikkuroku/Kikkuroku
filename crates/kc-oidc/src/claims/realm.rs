use std::sync::Arc;

use async_trait::async_trait;
use kc_model::{ProviderId, RealmContext};
use kc_storage::TenantTransaction;

use super::{CustomMapper, MapperError};

/// The custom mappers realms install themselves, found by name with the request's transaction.
#[async_trait]
pub trait RealmMappers: Send + Sync {
    /// The mapper `realm` runs as `name`; `None` when it installed none of that name, or a
    /// disabled one, or one that maps no claims.
    async fn mapper(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> Result<Option<Arc<dyn CustomMapper>>, MapperError>;
}
