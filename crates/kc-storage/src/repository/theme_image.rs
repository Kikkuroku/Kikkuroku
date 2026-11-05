use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{ImageDigest, ImageOwner, RealmContext, ThemeImage};

use crate::error::StorageResult;

/// The images of theme settings, a realm's or one of its organizations', stored once per owner
/// under their digest and deleted with their owner.
#[async_trait]
pub trait ThemeImageRepository: Send + Sync {
    /// Stores `image` unless its owner holds an image of that digest already, which is kept.
    /// `InvalidReference` for an organization the realm does not hold.
    async fn put(&self, image: ThemeImage) -> StorageResult<()>;
    async fn get(
        &self,
        realm: RealmContext,
        owner: ImageOwner,
        digest: &ImageDigest,
    ) -> StorageResult<Option<ThemeImage>>;
    /// Deletes the images of `owner` whose digests are not in `kept`; how many.
    async fn retain(
        &self,
        realm: RealmContext,
        owner: ImageOwner,
        kept: &BTreeSet<ImageDigest>,
    ) -> StorageResult<u64>;
}
