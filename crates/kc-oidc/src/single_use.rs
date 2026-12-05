//! Keys of single-use entries, and the entries a request used up.

use std::iter;

use kc_model::{SingleUseEntry, Timestamp};
use kc_storage::{StorageResult, TenantTransaction};

use crate::vocabulary::separator;

/// The single-use entries a request used up by proving who sent it: the `jti` of its client
/// assertion and of its DPoP proof. They are written with the request's transaction; when that
/// is rolled back they have to be written again ([`UsedUp::remember`]), as the assertion and
/// the proof were seen and stay used up whatever became of the request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsedUp(Vec<SingleUseEntry>);

impl UsedUp {
    pub fn of(entry: SingleUseEntry) -> Self {
        Self(vec![entry])
    }

    #[must_use]
    pub fn and(self, more: Self) -> Self {
        Self(self.0.into_iter().chain(more.0).collect())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Writes the entries that are not kept yet, at `now`.
    pub async fn remember(&self, tx: &dyn TenantTransaction, now: Timestamp) -> StorageResult<()> {
        for entry in &self.0 {
            tx.single_use().put_if_absent(entry.clone(), now).await?;
        }
        Ok(())
    }
}

/// The key of a single-use entry in `namespace` identified by `parts`.
pub fn key(namespace: &str, parts: &[&str]) -> String {
    iter::once(namespace)
        .chain(parts.iter().copied())
        .collect::<Vec<_>>()
        .join(separator::KEY)
}
