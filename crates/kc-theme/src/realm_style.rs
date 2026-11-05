//! The stylesheet of a realm's theme settings, loaded after the theme's.

use kc_model::realm::ThemeSettings;
use kc_model::{ImageDigest, ImageSlot};

use crate::assets::{PATH_SEPARATOR, digest_of};
use crate::vocabulary::asset;

/// The cascade layer of the realm's settings: after the theme's layers, so its properties win
/// over the theme's, and still a layer, so unlayered styles of the operator win over it.
const OPEN: &str = "@layer kc.realm {\n  :root {\n";
const SEED: &str = "    --kc-seed: ";
/// The panel's picture under the theme's scrim, which keeps the realm's name legible on it.
const PANEL: &str = "    --kc-hero-image: var(--kc-hero-scrim), url(\"";
/// From the stylesheet's own directory up to the realm's resources.
const PARENT: &str = "../";
const URL_END: &str = "\")";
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
        let seed = settings
            .seed
            .as_ref()
            .map(|seed| [SEED, seed.as_str(), DECLARATION_END].concat());
        let panel = settings.panel.as_ref().map(|panel| {
            [
                PANEL,
                PARENT,
                &image_path(panel, ImageSlot::Panel),
                URL_END,
                DECLARATION_END,
            ]
            .concat()
        });
        let declarations: String = seed.into_iter().chain(panel).collect();
        (!declarations.is_empty()).then(|| {
            let content = [OPEN, &declarations, CLOSE].concat();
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

/// Where the image `digest` in `slot` is below a realm's resources: `{digest}/{slot}`. The
/// digest names the content; a path naming another gets the slot's current image.
pub fn image_path(digest: &ImageDigest, slot: ImageSlot) -> String {
    [digest.as_str(), PATH_SEPARATOR, slot.as_str()].concat()
}

#[cfg(test)]
mod tests {
    use kc_model::realm::{ImageSlots, Layout, SeedColor};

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
    fn the_panel_s_picture_comes_from_the_realm_s_resources_under_the_scrim() {
        let panel = ImageDigest::parse(&"b".repeat(64)).unwrap();
        let settings = ThemeSettings::default().with_image(ImageSlot::Panel, Some(panel.clone()));
        let style = RealmStyle::of(&settings).unwrap();
        let declaration = format!(
            "--kc-hero-image: var(--kc-hero-scrim), url(\"../{}/panel\");",
            panel.as_str()
        );
        assert!(
            style.content().contains(&declaration),
            "{}",
            style.content()
        );
        assert!(!style.content().contains("--kc-seed"));
        let logo_only = ThemeSettings::default().with_image(ImageSlot::Logo, Some(panel));
        assert_eq!(RealmStyle::of(&logo_only), None, "the logo is in the page");
    }

    #[test]
    fn other_settings_come_at_another_path() {
        let teal = RealmStyle::of(&seeded(TEAL)).unwrap();
        let red = RealmStyle::of(&seeded(RED)).unwrap();
        assert_ne!(teal.digest(), red.digest());
        assert_eq!(RealmStyle::of(&seeded(TEAL)).unwrap(), teal);
    }
}
