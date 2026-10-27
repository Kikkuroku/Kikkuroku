use std::collections::BTreeSet;

use kc_model::realm::Localization;
use kc_model::validation::{Refused, Validated, validated};
use kc_model::{Invalid, Locale, Realm};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::vocabulary::{field, settings};

/// The languages of the realm's pages and e-mails. Without a default locale, pages offer every
/// language the theme has texts for, English by default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct LocaleSettingsRepresentation {
    pub default_locale: Option<Locale>,
    /// Always holds the default locale.
    pub supported_locales: BTreeSet<Locale>,
}

impl SettingsGroup for LocaleSettingsRepresentation {
    const SEGMENT: &'static str = settings::LOCALES;

    fn read(realm: &Realm) -> Self {
        realm
            .localization
            .as_ref()
            .map_or_else(Self::default, |localization| Self {
                default_locale: Some(localization.default_locale.clone()),
                supported_locales: localization.supported_locales.clone(),
            })
    }

    /// Supported locales need a default one.
    fn apply(self, realm: Realm) -> Validated<Realm> {
        let without_default = (self.default_locale.is_none() && !self.supported_locales.is_empty())
            .then(|| Refused::new(field::DEFAULT_LOCALE, Invalid::Required));
        let localization = self
            .default_locale
            .map(|default| Localization::new(default, self.supported_locales));
        validated(
            Realm {
                localization,
                ..realm
            },
            without_default,
        )
    }
}
