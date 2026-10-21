use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::names::Locale;

/// A realm without localization uses the server default locale only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Localization {
    pub default_locale: Locale,
    /// Always contains `default_locale` (see [`Localization::new`]).
    pub supported_locales: BTreeSet<Locale>,
}

impl Localization {
    #[must_use]
    pub fn new(default_locale: Locale, others: impl IntoIterator<Item = Locale>) -> Self {
        let supported_locales = others.into_iter().chain([default_locale.clone()]).collect();
        Self {
            default_locale,
            supported_locales,
        }
    }

    pub fn supports(&self, locale: &Locale) -> bool {
        self.supported_locales.contains(locale)
    }
}
