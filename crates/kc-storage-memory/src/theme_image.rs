use std::collections::BTreeSet;

use async_trait::async_trait;
use imbl::OrdMap;
use kc_model::{EntityKind, ImageDigest, ImageOwner, RealmContext, RealmId, ThemeImage};
use kc_storage::{StorageError, StorageResult, ThemeImageRepository};

use crate::state::TenantState;
use crate::transaction::MemoryTenantTransaction;

/// Theme images by realm, owner and digest.
pub(crate) type ThemeImages = OrdMap<(RealmId, ImageOwner, ImageDigest), ThemeImage>;

const KIND: EntityKind = EntityKind::ThemeImage;

impl TenantState {
    fn with_theme_image(&self, image: ThemeImage) -> StorageResult<Self> {
        self.require_realm(KIND, image.realm_id)?;
        if let ImageOwner::Organization(organization) = image.owner {
            let held = self
                .organizations
                .get(&organization)
                .is_some_and(|found| found.realm_id == image.realm_id);
            if !held {
                return Err(StorageError::invalid_reference(
                    KIND,
                    EntityKind::Organization,
                    organization,
                ));
            }
        }
        let key = (image.realm_id, image.owner, image.digest.clone());
        Ok(if self.theme_images.contains_key(&key) {
            self.clone()
        } else {
            Self {
                theme_images: self.theme_images.update(key, image),
                ..self.clone()
            }
        })
    }

    /// Without the images of `owner` in `realm` outside `kept`, and how many those were.
    fn retaining_theme_images(
        &self,
        realm: RealmId,
        owner: ImageOwner,
        kept: &BTreeSet<ImageDigest>,
    ) -> (Self, u64) {
        let retained: ThemeImages = self
            .theme_images
            .iter()
            .filter(|((image_realm, image_owner, digest), _)| {
                *image_realm != realm || *image_owner != owner || kept.contains(digest)
            })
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
        self.write(|state| Ok((state.with_theme_image(image.clone())?, ())))
    }

    async fn get(
        &self,
        realm: RealmContext,
        owner: ImageOwner,
        digest: &ImageDigest,
    ) -> StorageResult<Option<ThemeImage>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .theme_images
                .get(&(realm, owner, digest.clone()))
                .cloned()
        }))
    }

    async fn retain(
        &self,
        realm: RealmContext,
        owner: ImageOwner,
        kept: &BTreeSet<ImageDigest>,
    ) -> StorageResult<u64> {
        let realm = self.scope(realm)?;
        self.write(|state| Ok(state.retaining_theme_images(realm, owner, kept)))
    }
}
