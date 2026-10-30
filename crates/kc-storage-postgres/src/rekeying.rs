use async_trait::async_trait;
use kc_model::TenantId;
use kc_storage::{DataKeyRotation, Rekeyed, Rekeying, StorageError, StorageResult};

use crate::PgStore;
use crate::repos::secret_columns;

/// Why a store without key encryption keys does not rekey.
const NO_KEYS: &str = "no key encryption keys are configured";

#[async_trait]
impl Rekeying for PgStore {
    async fn rekey(&self, tenant: TenantId, rotation: DataKeyRotation) -> StorageResult<Rekeyed> {
        let encryption = self
            .encryption
            .as_deref()
            .ok_or_else(|| StorageError::encryption(NO_KEYS))?;
        let rewrapped = encryption.rewrap(&self.pool, tenant).await?;
        let added = match rotation {
            DataKeyRotation::Keep => None,
            DataKeyRotation::Rotate => Some(encryption.add_data_key(&self.pool, tenant).await?),
        };
        let resealed = encryption
            .reseal(&self.pool, tenant, &secret_columns())
            .await?;
        Ok(Rekeyed {
            rewrapped,
            added: added
                .map(u32::try_from)
                .transpose()
                .map_err(StorageError::encryption)?,
            resealed,
        })
    }
}
