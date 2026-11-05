use kc_model::realm::{Layout, SeedColor, ThemeSettings};
use kc_model::validation::{Refused, Validated, validated};
use kc_model::{ImageDigest, Realm};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::vocabulary::{field, settings};

/// How the realm's login pages look: how they arrange the form and the realm's panel, and the
/// colour their palette is computed from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ThemeSettingsRepresentation {
    #[serde(default)]
    pub layout: LayoutRepresentation,
    /// `#` and six hexadecimal digits; absent: the theme's colour.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    /// The SHA-256 of the logo, shown in place of the realm's name. Read-only: replaced and
    /// removed at `…/settings/theme/logo`, kept by a `PUT` of the settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo: Option<String>,
    /// The SHA-256 of the panel's picture. Read-only: replaced and removed at
    /// `…/settings/theme/panel`, kept by a `PUT` of the settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel: Option<String>,
}

/// `split`: the form beside the panel, the panel a band above it on a narrow screen;
/// `centered`: the form on a card amid the panel's colour; `background`: the form on a card
/// over the panel's picture; `minimal`: the form alone. The last three show the realm's name
/// above the form.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LayoutRepresentation {
    #[default]
    Split,
    Centered,
    Background,
    Minimal,
}

impl From<Layout> for LayoutRepresentation {
    fn from(layout: Layout) -> Self {
        match layout {
            Layout::Split => Self::Split,
            Layout::Centered => Self::Centered,
            Layout::Background => Self::Background,
            Layout::Minimal => Self::Minimal,
        }
    }
}

impl From<LayoutRepresentation> for Layout {
    fn from(layout: LayoutRepresentation) -> Self {
        match layout {
            LayoutRepresentation::Split => Self::Split,
            LayoutRepresentation::Centered => Self::Centered,
            LayoutRepresentation::Background => Self::Background,
            LayoutRepresentation::Minimal => Self::Minimal,
        }
    }
}

impl SettingsGroup for ThemeSettingsRepresentation {
    const SEGMENT: &'static str = settings::THEME;

    fn read(realm: &Realm) -> Self {
        Self {
            layout: realm.theme.layout.into(),
            seed: realm
                .theme
                .seed
                .as_ref()
                .map(|seed| seed.as_str().to_owned()),
            logo: shown(realm.theme.logo.as_ref()),
            panel: shown(realm.theme.panel.as_ref()),
        }
    }

    fn apply(self, realm: Realm) -> Validated<Realm> {
        let seed = seed(self.seed.as_deref());
        let theme = ThemeSettings {
            layout: self.layout.into(),
            seed: seed.as_ref().ok().cloned().flatten(),
            ..realm.theme.clone()
        };
        validated(Realm { theme, ..realm }, seed.err())
    }
}

/// The colour `raw` names, if any; anything but `#` and six hex digits is refused on `seed`.
pub(crate) fn seed(raw: Option<&str>) -> Result<Option<SeedColor>, Refused> {
    raw.map(SeedColor::parse)
        .transpose()
        .map_err(|error| Refused::new(field::SEED, error.reason().clone()))
}

/// The hex digits of `digest`, as representations show images.
pub(crate) fn shown(digest: Option<&ImageDigest>) -> Option<String> {
    digest.map(|digest| digest.as_str().to_owned())
}

#[cfg(test)]
mod tests {
    use kc_model::realm::ImageSlots;
    use kc_model::validation::FieldPath;
    use kc_model::{ImageSlot, RealmId, TenantContext, TenantId};

    use super::*;

    const TEAL: &str = "#0f766e";
    const SHOUTED_TEAL: &str = "#0F766E";
    const NOT_A_COLOUR: &str = "teal";

    fn representation() -> ThemeSettingsRepresentation {
        ThemeSettingsRepresentation {
            layout: LayoutRepresentation::Split,
            seed: None,
            logo: None,
            panel: None,
        }
    }

    #[test]
    fn images_are_read_only_here() {
        let logo = ImageDigest::parse(&"a".repeat(64)).unwrap();
        let realm = Realm {
            theme: ThemeSettings::default().with_image(ImageSlot::Logo, Some(logo.clone())),
            ..realm()
        };
        let applied = ThemeSettingsRepresentation {
            logo: Some("b".repeat(64)),
            panel: Some("c".repeat(64)),
            ..representation()
        }
        .apply(realm)
        .unwrap();
        assert_eq!(applied.theme.logo, Some(logo.clone()));
        assert_eq!(applied.theme.panel, None);
        assert_eq!(
            ThemeSettingsRepresentation::read(&applied).logo,
            Some(logo.as_str().to_owned())
        );
    }

    fn realm() -> Realm {
        Realm::new(
            RealmId::generate(),
            TenantContext::new(TenantId::generate()),
            "main".parse().unwrap(),
        )
    }

    #[test]
    fn settings_round_trip_with_the_colour_kept_lowercase() {
        let given = ThemeSettingsRepresentation {
            layout: LayoutRepresentation::Background,
            seed: Some(SHOUTED_TEAL.to_owned()),
            ..representation()
        };
        let applied = given.apply(realm()).unwrap();
        assert_eq!(applied.theme.layout, Layout::Background);
        assert_eq!(
            ThemeSettingsRepresentation::read(&applied),
            ThemeSettingsRepresentation {
                layout: LayoutRepresentation::Background,
                seed: Some(TEAL.to_owned()),
                ..representation()
            }
        );
    }

    #[test]
    fn a_missing_colour_leaves_the_themes() {
        let applied = ThemeSettingsRepresentation {
            layout: LayoutRepresentation::Minimal,
            ..representation()
        }
        .apply(realm())
        .unwrap();
        assert_eq!(applied.theme.seed, None);
    }

    #[test]
    fn colours_that_are_not_hex_are_refused_on_the_seed() {
        let refused = ThemeSettingsRepresentation {
            seed: Some(NOT_A_COLOUR.to_owned()),
            ..representation()
        }
        .apply(realm())
        .unwrap_err();
        assert_eq!(
            refused.iter().map(Refused::at).collect::<Vec<_>>(),
            [&FieldPath::from(field::SEED)]
        );
    }
}
