use serde::{Deserialize, Serialize};

use crate::StringMap;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{RealmId, TenantId};
use crate::names::Locale;

/// Realm-specific overrides of message texts for one locale.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalizedTexts {
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub locale: Locale,
    pub texts: StringMap,
}

impl LocalizedTexts {
    #[must_use]
    pub fn new(realm: RealmContext, locale: Locale) -> Self {
        Self {
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            locale,
            texts: StringMap::new(),
        }
    }

    #[must_use]
    pub fn with(self, key: impl Into<String>, text: impl Into<String>) -> Self {
        let texts = self
            .texts
            .into_iter()
            .chain([(key.into(), text.into())])
            .collect();
        Self { texts, ..self }
    }

    pub fn text(&self, key: &str) -> Option<&str> {
        self.texts.get(key).map(String::as_str)
    }
}

impl_realm_scoped!(LocalizedTexts => LocalizedTexts);
