//! The stylesheet of a realm's theme settings, loaded after the theme's.

use kc_model::realm::ThemeSettings;

use crate::assets::{PATH_SEPARATOR, digest_of};
use crate::vocabulary::asset;

/// The cascade layer of the realm's settings: after the theme's layers, so its properties win
/// over the theme's, and still a layer, so unlayered styles of the operator win over it.
const OPEN: &str = "@layer kc.realm {\n  :root {\n";
const SEED: &str = "    --kc-seed: ";
const DECLARATION_END: &str = ";\n";
const CLOSE: &str = "  }\n}\n";

/// The realm's stylesheet, addressed by a digest of its content like the theme's assets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealmStyle {
    content: String,
    digest: String,
}

impl RealmStyle {
    /// `None` when the settings leave every property to the theme.
    pub fn of(settings: &ThemeSettings) -> Option<Self> {
        settings.seed.as_ref().map(|seed| {
            let content = [OPEN, SEED, seed.as_str(), DECLARATION_END, CLOSE].concat();
            Self {
                digest: digest_of(content.as_bytes()),
                content,
            }
        })
    }

    pub fn content(&self) -> &str {
        &self.content
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Where it is below a realm's resources: `{digest}/realm.css`.
    pub fn path(&self) -> String {
        [
            self.digest.as_str(),
            PATH_SEPARATOR,
            asset::REALM_STYLESHEET,
        ]
        .concat()
    }
}

#[cfg(test)]
mod tests {
    use kc_model::realm::{Layout, SeedColor};

    use super::*;

    const TEAL: &str = "#0f766e";
    const RED: &str = "#b3261e";
    const DECLARATION: &str = "--kc-seed: #0f766e;";
    const LAYER: &str = "@layer kc.realm";

    fn seeded(color: &str) -> ThemeSettings {
        ThemeSettings {
            seed: Some(SeedColor::parse(color).unwrap()),
            ..ThemeSettings::default()
        }
    }

    #[test]
    fn settings_without_a_colour_need_no_stylesheet() {
        assert_eq!(RealmStyle::of(&ThemeSettings::default()), None);
        let centered = ThemeSettings {
            layout: Layout::Centered,
            ..ThemeSettings::default()
        };
        assert_eq!(RealmStyle::of(&centered), None);
    }

    #[test]
    fn the_seed_is_set_in_the_realms_layer() {
        let style = RealmStyle::of(&seeded(TEAL)).unwrap();
        assert!(style.content().starts_with(LAYER), "{}", style.content());
        assert!(style.content().contains(DECLARATION), "{}", style.content());
        assert_eq!(
            style.path(),
            [style.digest(), PATH_SEPARATOR, asset::REALM_STYLESHEET].concat()
        );
    }

    #[test]
    fn other_settings_come_at_another_path() {
        let teal = RealmStyle::of(&seeded(TEAL)).unwrap();
        let red = RealmStyle::of(&seeded(RED)).unwrap();
        assert_ne!(teal.digest(), red.digest());
        assert_eq!(RealmStyle::of(&seeded(TEAL)).unwrap(), teal);
    }
}
