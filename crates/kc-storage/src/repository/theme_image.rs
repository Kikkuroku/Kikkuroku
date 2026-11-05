use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{ImageDigest, RealmContext, ThemeImage};

use crate::error::StorageResult;

/// The images of realms' theme settings, stored once per realm under their digest and deleted
/// with the realm.
#[async_trait]
pub trait ThemeImageRepository: Send + Sync {
    /// Stores `image` unless its realm holds an image of that digest already, which is kept.
    async fn put(&self, image: ThemeImage) -> StorageResult<()>;
    async fn get(
        &self,
        realm: RealmContext,
        digest: &ImageDigest,
    ) -> StorageResult<Option<ThemeImage>>;
    /// Deletes the realm's images whose digests are not in `kept`; how many.
    async fn retain(&self, realm: RealmContext, kept: &BTreeSet<ImageDigest>)
    -> StorageResult<u64>;
}
