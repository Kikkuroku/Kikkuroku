use std::collections::BTreeSet;

use kc_admin_api::representation::settings::LocaleSettingsRepresentation;
use kc_model::Locale;
use serde::Deserialize;

use super::Unsettled;
use crate::vocabulary::realm_setting as setting;

/// Keycloak's languages: without internationalization, its pages are in English alone.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct KcLocales {
    internationalization_enabled: Option<bool>,
    supported_locales: Option<Vec<String>>,
    default_locale: Option<String>,
}

impl KcLocales {
    /// The native group, if the export sets any of it.
    pub(crate) fn group(&self) -> Result<Option<LocaleSettingsRepresentation>, Unsettled> {
        if *self == Self::default() {
            return Ok(None);
        }
        let english = || locale(setting::DEFAULT_LOCALE, setting::ENGLISH);
        if self.internationalization_enabled != Some(true) {
            let english = english()?;
            return Ok(Some(LocaleSettingsRepresentation {
                supported_locales: BTreeSet::from([english.clone()]),
                default_locale: Some(english),
            }));
        }
        let default = self
            .default_locale
            .as_deref()
            .filter(|name| !name.is_empty())
            .map_or_else(english, |name| locale(setting::DEFAULT_LOCALE, name))?;
        let supported = self
            .supported_locales
            .iter()
            .flatten()
            .map(|name| locale(setting::SUPPORTED_LOCALES, name))
            .chain([Ok(default.clone())])
            .collect::<Result<BTreeSet<_>, _>>()?;
        Ok(Some(LocaleSettingsRepresentation {
            default_locale: Some(default),
            supported_locales: supported,
        }))
    }
}

fn locale(setting: &'static str, name: &str) -> Result<Locale, Unsettled> {
    name.parse().map_err(|_| Unsettled::Invalid {
        setting,
        value: name.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn group(export: Value) -> Result<Option<LocaleSettingsRepresentation>, Unsettled> {
        serde_json::from_value::<KcLocales>(export).unwrap().group()
    }

    fn names(settings: &LocaleSettingsRepresentation) -> (Option<&str>, Vec<&str>) {
        (
            settings.default_locale.as_ref().map(Locale::as_str),
            settings
                .supported_locales
                .iter()
                .map(Locale::as_str)
                .collect(),
        )
    }

    #[test]
    fn languages_carry_over_with_their_default() {
        let read = group(json!({"internationalizationEnabled": true,
                                "supportedLocales": ["en", "pl"], "defaultLocale": "de"}))
        .unwrap()
        .unwrap();
        assert_eq!(names(&read), (Some("de"), vec!["de", "en", "pl"]));
        let unset = group(json!({"internationalizationEnabled": true, "supportedLocales": ["pl"]}))
            .unwrap()
            .unwrap();
        assert_eq!(names(&unset), (Some("en"), vec!["en", "pl"]));
    }

    #[test]
    fn realms_without_internationalization_speak_english() {
        let read = group(json!({"internationalizationEnabled": false,
                                "supportedLocales": ["pl"], "defaultLocale": "pl"}))
        .unwrap()
        .unwrap();
        assert_eq!(names(&read), (Some("en"), vec!["en"]));
        assert_eq!(group(json!({})), Ok(None));
    }

    #[test]
    fn unreadable_locales_are_refused() {
        let refused = group(json!({"internationalizationEnabled": true,
                                   "supportedLocales": ["pl_PL"]}));
        assert_eq!(
            refused,
            Err(Unsettled::Invalid {
                setting: setting::SUPPORTED_LOCALES,
                value: "pl_PL".to_owned()
            })
        );
    }
}
