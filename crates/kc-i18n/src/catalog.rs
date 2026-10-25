use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use kc_model::{Locale, StringMap};

use crate::vocabulary::separator::LOCALE_SUBTAG;

/// Message bundles by locale; the bundle of `fallback` covers the keys the others miss.
#[derive(Debug, Clone)]
pub struct Catalog {
    bundles: BTreeMap<&'static str, StringMap>,
    fallback: &'static str,
}

/// A bundle that is no JSON object of strings, or a fallback without a bundle.
#[derive(Debug)]
pub struct CatalogError(Box<dyn Error + Send + Sync>);

impl Catalog {
    /// `bundles` as JSON objects of strings by locale, e.g. compiled in with `include_str!`.
    pub fn from_json(
        bundles: &[(&'static str, &'static str)],
        fallback: &'static str,
    ) -> Result<Self, CatalogError> {
        let bundles: BTreeMap<_, _> = bundles
            .iter()
            .map(|(locale, json)| {
                serde_json::from_str(json)
                    .map(|bundle| (*locale, bundle))
                    .map_err(|err| CatalogError(Box::new(err)))
            })
            .collect::<Result<_, _>>()?;
        if !bundles.contains_key(fallback) {
            return Err(CatalogError(NO_FALLBACK.into()));
        }
        Ok(Self { bundles, fallback })
    }

    /// The fallback bundle overlaid with the bundles of `requested`'s language and of
    /// `requested` itself, and then with `texts`, e.g. a realm's own.
    pub fn messages(&self, requested: &Locale, texts: &StringMap) -> StringMap {
        let bundle = |name: &str| self.bundles.get(name).into_iter().flatten();
        bundle(self.fallback)
            .chain(bundle(language(requested)))
            .chain(bundle(requested.as_str()))
            .map(|(key, value)| (key.clone(), value.clone()))
            .chain(texts.clone())
            .collect()
    }

    /// The locales with a bundle.
    pub fn locales(&self) -> Vec<&'static str> {
        self.bundles.keys().copied().collect()
    }
}

/// The language of `locale`, e.g. `pl` of `pl-PL`.
pub fn language(locale: &Locale) -> &str {
    locale
        .as_str()
        .split(LOCALE_SUBTAG)
        .next()
        .unwrap_or_default()
}

const NO_FALLBACK: &str = "the fallback locale has no bundle";

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Error for CatalogError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.0.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENGLISH: &str = r#"{"greeting": "Hello", "farewell": "Bye", "title": "Account"}"#;
    const POLISH: &str = r#"{"greeting": "Cześć", "farewell": "Pa"}"#;
    const POLISH_POLAND: &str = r#"{"farewell": "Do widzenia"}"#;

    fn catalog() -> Catalog {
        Catalog::from_json(
            &[("en", ENGLISH), ("pl", POLISH), ("pl-PL", POLISH_POLAND)],
            "en",
        )
        .unwrap()
    }

    #[test]
    fn locales_overlay_their_language_and_the_fallback_then_the_texts() {
        let texts = StringMap::from([("title".to_owned(), "Konto".to_owned())]);
        let messages = catalog().messages(&Locale::parse("pl-PL").unwrap(), &texts);
        assert_eq!(messages["greeting"], "Cześć");
        assert_eq!(messages["farewell"], "Do widzenia");
        assert_eq!(messages["title"], "Konto");
    }

    #[test]
    fn unknown_locales_get_the_fallback() {
        let messages = catalog().messages(&Locale::parse("de").unwrap(), &StringMap::new());
        assert_eq!(messages["greeting"], "Hello");
        assert_eq!(catalog().locales(), ["en", "pl", "pl-PL"]);
    }

    #[test]
    fn malformed_bundles_and_missing_fallbacks_are_refused() {
        assert!(Catalog::from_json(&[("en", "[]")], "en").is_err());
        assert!(Catalog::from_json(&[("pl", POLISH)], "en").is_err());
    }
}
