use std::collections::BTreeSet;

use async_trait::async_trait;
use kc_model::{EntityKind, Locale, LocalizedTexts, RealmContext, RealmId};
use kc_storage::{LocalizationRepository, StorageResult};

use crate::state::TenantState;
use crate::transaction::MemoryTenantTransaction;

impl TenantState {
    fn with_texts(&self, texts: LocalizedTexts) -> StorageResult<(Self, LocalizedTexts)> {
        self.require_realm(EntityKind::LocalizedTexts, texts.realm_id)?;
        let localizations = self
            .localizations
            .update((texts.realm_id, texts.locale.clone()), texts.clone());
        Ok((
            Self {
                localizations,
                ..self.clone()
            },
            texts,
        ))
    }

    fn without_texts(&self, realm: RealmId, locale: &Locale) -> Option<Self> {
        let key = (realm, locale.clone());
        self.localizations.contains_key(&key).then(|| Self {
            localizations: self.localizations.without(&key),
            ..self.clone()
        })
    }
}

#[async_trait]
impl LocalizationRepository for MemoryTenantTransaction {
    async fn get(
        &self,
        realm: RealmContext,
        locale: &Locale,
    ) -> StorageResult<Option<LocalizedTexts>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| state.localizations.get(&(realm, locale.clone())).cloned()))
    }

    async fn locales(&self, realm: RealmContext) -> StorageResult<BTreeSet<Locale>> {
        let realm = self.scope(realm)?;
        Ok(self.read(|state| {
            state
                .localizations
                .keys()
                .filter(|(r, _)| *r == realm)
                .map(|(_, locale)| locale.clone())
                .collect()
        }))
    }

    async fn put(&self, texts: LocalizedTexts) -> StorageResult<LocalizedTexts> {
        let texts = self.owned(texts)?;
        self.write(|state| state.with_texts(texts.clone()))
    }

    async fn delete(&self, realm: RealmContext, locale: &Locale) -> StorageResult<bool> {
        let realm = self.scope(realm)?;
        self.remove(|state| state.without_texts(realm, locale))
    }
}
