use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{Locale, LocalizedTexts, RealmContext, RealmScoped};
use kc_storage::{LocalizationRepository, StorageResult};

use crate::key::Lookup;
use crate::transaction::CachedTenantTransaction;

#[async_trait]
impl LocalizationRepository for CachedTenantTransaction {
    async fn get(
        &self,
        realm: RealmContext,
        locale: &Locale,
    ) -> StorageResult<Option<LocalizedTexts>> {
        let load = self.inner.localizations().get(realm, locale);
        self.realm_level(realm, Lookup::Texts(locale.clone()), load)
            .await
    }

    async fn locales(&self, realm: RealmContext) -> StorageResult<BTreeSet<Locale>> {
        self.realm_level(
            realm,
            Lookup::Locales,
            self.inner.localizations().locales(realm),
        )
        .await
    }

    async fn put(&self, texts: LocalizedTexts) -> StorageResult<LocalizedTexts> {
        self.touch(texts.realm_context());
        self.inner.localizations().put(texts).await
    }

    async fn delete(&self, realm: RealmContext, locale: &Locale) -> StorageResult<bool> {
        self.touch(realm);
        self.inner.localizations().delete(realm, locale).await
    }
}
