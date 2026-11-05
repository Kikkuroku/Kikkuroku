use std::collections::BTreeSet;

use async_trait::async_trait;
use imbl::OrdMap;
use kc_model::{EntityKind, ImageDigest, RealmContext, RealmId, ThemeImage};
use kc_storage::{StorageResult, ThemeImageRepository};

use crate::state::TenantState;
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn with_theme_image(&self, image: ThemeImage) -> Self {
        let key = (image.realm_id, image.digest.clone());
        if self.theme_images.contains_key(&key) {
            self.clone()
        } else {
            Self {
                theme_images: self.theme_images.update(key, image),
                ..self.clone()
            }
        }
    }

    /// Without the images of `realm` outside `kept`, and how many those were.
    fn retaining_theme_images(&self, realm: RealmId, kept: &BTreeSet<ImageDigest>) -> (Self, u64) {
        let retained: OrdMap<(RealmId, ImageDigest), ThemeImage> = self
            .theme_images
            .iter()
            .filter(|((image_realm, digest), _)| *image_realm != realm || kept.contains(digest))
            .map(|(key, image)| (key.clone(), image.clone()))
            .collect();
        let deleted = self.theme_images.len().saturating_sub(retained.len());
        (
            Self {
                theme_images: retained,
                ..self.clone()
            },
            u64::try_from(deleted).unwrap_or(u64::MAX),
        )
    }
}

#[async_trait]
impl ThemeImageRepository for MemoryTenantTransaction {
    async fn put(&self, image: ThemeImage) -> StorageResult<()> {
        let image = self.owned(image)?;
        self.write(|state| {
            state.require_realm(EntityKind::ThemeImage, image.realm_id)?;
            Ok((state.with_theme_image(image.clone()), ()))
        })
    }

    async fn get(
        &self,
        realm: RealmContext,
        digest: &ImageDigest,
    ) -> StorageResult<Option<ThemeImage>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| state.theme_images.get(&(realm, digest.clone())).cloned()))
    }

    async fn retain(
        &self,
        realm: RealmContext,
        kept: &BTreeSet<ImageDigest>,
    ) -> StorageResult<u64> {
        let realm = self.scope(realm)?;
        self.write(|state| Ok(state.retaining_theme_images(realm, kept)))
    }
}
