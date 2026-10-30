//! Moving the secrets a storage backend holds onto its current keys.

use std::fmt::Debug;

use async_trait::async_trait;
use kc_model::TenantId;

use crate::error::StorageResult;

/// Moves the secrets a backend seals onto its current keys, one tenant at a time. Rekeying runs
/// next to the tenant's other transactions; one writing a row it reseals at the same time may
/// fail with a retryable `Conflict`.
#[async_trait]
pub trait Rekeying: Send + Sync + Debug {
    /// Wraps `tenant`'s data keys with the current key encryption key, adds a newer data key
    /// first when `rotation` asks for one, then seals with the newest data key every secret of
    /// the tenant's rows stored in the open or sealed with an older one. Data keys stay: rows
    /// written meanwhile by transactions that began before may still use them.
    async fn rekey(&self, tenant: TenantId, rotation: DataKeyRotation) -> StorageResult<Rekeyed>;
}

/// Whether rekeying adds a data key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DataKeyRotation {
    #[default]
    Keep,
    /// A newer data key seals from now on.
    Rotate,
}

/// What rekeying a tenant did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rekeyed {
    /// Data keys wrapped anew with the current key encryption key.
    pub rewrapped: u64,
    /// The version of the data key added.
    pub added: Option<u32>,
    /// Stored values sealed anew.
    pub resealed: u64,
}
