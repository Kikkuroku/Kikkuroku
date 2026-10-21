use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{Locale, LocalizedTexts, RealmContext};

use crate::error::StorageResult;

#[async_trait]
pub trait LocalizationRepository: Send + Sync {
    async fn get(
        &self,
        realm: RealmContext,
        locale: &Locale,
    ) -> StorageResult<Option<LocalizedTexts>>;
    async fn locales(&self, realm: RealmContext) -> StorageResult<BTreeSet<Locale>>;
    /// Creates or replaces the texts of `texts.locale`.
    async fn put(&self, texts: LocalizedTexts) -> StorageResult<LocalizedTexts>;
    async fn delete(&self, realm: RealmContext, locale: &Locale) -> StorageResult<bool>;
}
