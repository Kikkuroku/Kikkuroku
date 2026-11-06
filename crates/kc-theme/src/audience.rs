use kc_model::realm::ThemeSettings;
use kc_model::{Locale, Realm, StringMap};

/// Who a page is rendered for.
#[derive(Debug, Clone, Copy)]
pub struct Audience<'a> {
    pub realm: &'a Realm,
    /// The settings the page shows: the realm's, or an organization's over them at a login
    /// for the organization.
    pub theme: &'a ThemeSettings,
    /// The name the page shows: the realm's, or the organization's.
    pub name: &'a str,
    pub locale: &'a Locale,
    /// The realm's own texts for `locale`; they win over the theme's.
    pub texts: &'a StringMap,
    /// The path of the realm's resources, where the pages' assets are (`{realm}/resources`),
    /// so they load from the host showing the page.
    pub resources: &'a str,
}

impl<'a> Audience<'a> {
    /// A page of the realm itself: its settings and its display name, else its name.
    pub fn of_realm(
        realm: &'a Realm,
        locale: &'a Locale,
        texts: &'a StringMap,
        resources: &'a str,
    ) -> Self {
        Self {
            realm,
            theme: &realm.theme,
            name: realm.display_name.as_deref().unwrap_or(realm.name.as_str()),
            locale,
            texts,
            resources,
        }
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{RealmId, TenantContext, TenantId};

    use super::*;

    #[test]
    fn a_realm_shows_its_display_name_else_its_name() {
        let realm = Realm::new(
            RealmId::generate(),
            TenantContext::new(TenantId::generate()),
            "shop".parse().unwrap(),
        );
        let (locale, texts) = ("en".parse().unwrap(), StringMap::new());
        assert_eq!(
            Audience::of_realm(&realm, &locale, &texts, "r").name,
            "shop"
        );
        let named = Realm {
            display_name: Some("The Shop".to_owned()),
            ..realm
        };
        assert_eq!(
            Audience::of_realm(&named, &locale, &texts, "r").name,
            "The Shop"
        );
    }
}
