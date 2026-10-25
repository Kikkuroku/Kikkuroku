//! The locale a realm's pages are shown in.

use kc_model::{Locale, Realm};

use super::mail;

/// `Accept-Language` syntax.
mod accept_language {
    pub(super) const ENTRY: char = ',';
    pub(super) const PARAMETERS: char = ';';
    pub(super) const SUBTAG: char = '-';
}

/// The language of the first `preferred` locale, else of the first `Accept-Language` entry,
/// that the realm supports (or, without realm localization, the theme has texts for); else the
/// realm's default.
pub(super) fn negotiate_locale(
    preferred: &[Locale],
    accept: Option<&str>,
    realm: &Realm,
    theme: &[&str],
) -> Locale {
    let supported = |locale: &Locale| match &realm.localization {
        Some(localization) => localization.supports(locale),
        None => theme.contains(&locale.as_str()),
    };
    let accepted = accept
        .into_iter()
        .flat_map(|value| value.split(accept_language::ENTRY))
        .filter_map(|entry| entry.split(accept_language::PARAMETERS).next());
    preferred
        .iter()
        .map(Locale::as_str)
        .chain(accepted)
        .filter_map(|tag| tag.trim().split(accept_language::SUBTAG).next())
        .filter_map(|language| Locale::parse(&language.to_ascii_lowercase()).ok())
        .find(supported)
        .unwrap_or_else(|| mail::realm_locale(realm))
}

#[cfg(test)]
mod tests {
    use kc_model::realm::Localization;
    use kc_model::{RealmId, TenantContext, TenantId};
    use proptest::collection::{btree_set, vec};
    use proptest::prelude::*;

    use super::*;

    const LANGUAGES: [&str; 5] = ["en", "pl", "de", "fr", "es"];
    const REGIONS: [&str; 3] = ["", "-GB", "-PL"];
    const QUALITY: &str = ";q=0.5";
    const REALM: &str = "main";

    fn language() -> impl Strategy<Value = &'static str> {
        prop::sample::select(LANGUAGES.as_slice())
    }

    /// A realm supporting `others` besides `default`.
    fn realm(default: &str, others: &std::collections::BTreeSet<&str>) -> Realm {
        Realm {
            localization: Some(Localization::new(
                Locale::parse(default).unwrap(),
                others.iter().map(|tag| Locale::parse(tag).unwrap()),
            )),
            ..Realm::new(
                RealmId::generate(),
                TenantContext::new(TenantId::generate()),
                REALM.parse().unwrap(),
            )
        }
    }

    /// An `Accept-Language` header naming `languages` with regions and weights.
    fn header() -> impl Strategy<Value = (Vec<&'static str>, String)> {
        vec(
            (
                language(),
                prop::sample::select(REGIONS.as_slice()),
                any::<bool>(),
            ),
            0..4,
        )
        .prop_map(|entries| {
            let languages = entries.iter().map(|(language, ..)| *language).collect();
            let header = entries
                .iter()
                .map(|(language, region, weighted)| {
                    [
                        *language,
                        region,
                        weighted.then_some(QUALITY).unwrap_or_default(),
                    ]
                    .concat()
                })
                .collect::<Vec<_>>()
                .join(accept_language::ENTRY.to_string().as_str());
            (languages, header)
        })
    }

    proptest! {
        #[test]
        fn the_first_supported_language_wins(
            default in language(),
            others in btree_set(language(), 0..4),
            preferred in vec(language(), 0..3),
            (accepted, header) in header(),
        ) {
            let realm = realm(default, &others);
            let preferred: Vec<Locale> =
                preferred.iter().map(|tag| Locale::parse(tag).unwrap()).collect();
            let supported = |tag: &&str| *tag == default || others.contains(tag);
            let expected = preferred
                .iter()
                .map(Locale::as_str)
                .chain(accepted.iter().copied())
                .find(supported)
                .unwrap_or(default);
            let negotiated = negotiate_locale(&preferred, Some(&header), &realm, &[]);
            prop_assert_eq!(negotiated.as_str(), expected);
        }
    }
}
