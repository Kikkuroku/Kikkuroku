use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use std::collections::BTreeSet;

use crate::error::ValidationError;
use crate::theme_image::{ImageDigest, ImageSlot};

const SEED: &str = "seed colour";
const HASH: char = '#';
const HEX_DIGITS: usize = 6;
const NOT_HEX: &str = "is not # followed by six hexadecimal digits";

/// The realm's own look of its login pages (M7 decision 6): typed settings, no templates or
/// stylesheets of its own.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ThemeSettings {
    pub layout: Layout,
    /// The colour the pages' palette is computed from; `None`: the theme's.
    pub seed: Option<SeedColor>,
    /// Shown in place of the realm's name.
    pub logo: Option<ImageDigest>,
    /// The panel's picture, in place of the palette's.
    pub panel: Option<ImageDigest>,
}

/// Settings that show an image in each slot, or none.
pub trait ImageSlots: Sized {
    fn image(&self, slot: ImageSlot) -> Option<&ImageDigest>;

    /// The settings with `image` in `slot`, or nothing there.
    #[must_use]
    fn with_image(self, slot: ImageSlot, image: Option<ImageDigest>) -> Self;

    /// The digests of every image the settings show.
    fn images(&self) -> BTreeSet<ImageDigest> {
        ImageSlot::ALL
            .into_iter()
            .filter_map(|slot| self.image(slot).cloned())
            .collect()
    }
}

impl ImageSlots for ThemeSettings {
    fn image(&self, slot: ImageSlot) -> Option<&ImageDigest> {
        match slot {
            ImageSlot::Logo => self.logo.as_ref(),
            ImageSlot::Panel => self.panel.as_ref(),
        }
    }

    fn with_image(self, slot: ImageSlot, image: Option<ImageDigest>) -> Self {
        match slot {
            ImageSlot::Logo => Self {
                logo: image,
                ..self
            },
            ImageSlot::Panel => Self {
                panel: image,
                ..self
            },
        }
    }
}

/// How the login pages arrange the form and the realm's panel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layout {
    /// The form beside the panel; on a narrow screen the panel is a band above it.
    #[default]
    Split,
    /// The form on a card in the middle of the panel's colour, the realm's name above it.
    Centered,
    /// The form alone under the realm's name, without the panel.
    Minimal,
    /// The form on a card over the panel, which fills the page.
    Background,
}

impl Layout {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Split => "split",
            Self::Centered => "centered",
            Self::Minimal => "minimal",
            Self::Background => "background",
        }
    }
}

/// A colour as `#` and six lowercase hexadecimal digits.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SeedColor(String);

impl SeedColor {
    /// Upper-case digits are accepted and kept lowercase.
    pub fn parse(raw: &str) -> Result<Self, ValidationError> {
        raw.strip_prefix(HASH)
            .filter(|digits| {
                digits.len() == HEX_DIGITS && digits.chars().all(|c| c.is_ascii_hexdigit())
            })
            .map(|_| Self(raw.to_ascii_lowercase()))
            .ok_or_else(|| ValidationError::malformed(SEED, NOT_HEX))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SeedColor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for SeedColor {
    type Err = ValidationError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl TryFrom<String> for SeedColor {
    type Error = ValidationError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl From<SeedColor> for String {
    fn from(color: SeedColor) -> Self {
        color.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEAL: &str = "#0f766e";
    const SHOUTED_TEAL: &str = "#0F766E";

    #[test]
    fn colours_are_a_hash_and_six_hex_digits_kept_lowercase() {
        assert_eq!(SeedColor::parse(TEAL).unwrap().as_str(), TEAL);
        assert_eq!(SeedColor::parse(SHOUTED_TEAL).unwrap().as_str(), TEAL);
        for refused in [
            "0f766e",
            "#fff",
            "#0f766e0",
            "#0f766g",
            "teal",
            "",
            "#",
            "#0f766e;}",
            "#٠f766e",
        ] {
            assert!(SeedColor::parse(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn settings_default_to_the_split_layout_and_the_themes_colour() {
        let settings: ThemeSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(settings, ThemeSettings::default());
        assert_eq!(settings.layout, Layout::Split);
        assert_eq!(settings.seed, None);
    }

    #[test]
    fn images_go_in_their_slots_and_one_may_fill_both() {
        let digest = |letter: char| ImageDigest::parse(&letter.to_string().repeat(64)).unwrap();
        let settings = ThemeSettings::default()
            .with_image(ImageSlot::Logo, Some(digest('a')))
            .with_image(ImageSlot::Panel, Some(digest('a')));
        assert_eq!(settings.image(ImageSlot::Logo), Some(&digest('a')));
        assert_eq!(settings.images(), BTreeSet::from([digest('a')]));
        let replaced = settings
            .with_image(ImageSlot::Panel, Some(digest('b')))
            .with_image(ImageSlot::Logo, None);
        assert_eq!(replaced.image(ImageSlot::Logo), None);
        assert_eq!(replaced.images(), BTreeSet::from([digest('b')]));
    }

    #[test]
    fn layouts_serialize_by_the_names_pages_use() {
        for layout in [
            Layout::Split,
            Layout::Centered,
            Layout::Minimal,
            Layout::Background,
        ] {
            assert_eq!(
                serde_json::to_value(layout).unwrap(),
                serde_json::Value::from(layout.as_str())
            );
        }
        assert!(serde_json::from_str::<SeedColor>("\"#xyz\"").is_err());
    }
}
