use kc_model::OrganizationTheme;
use kc_model::validation::{Validated, validated};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::settings::LayoutRepresentation;
use super::settings::theme::{seed, shown};

/// An organization's look at logins for it, over its realm's (`/settings/theme`): what it
/// leaves out is the realm's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrganizationThemeRepresentation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<LayoutRepresentation>,
    /// `#` and six hexadecimal digits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    /// The SHA-256 of the organization's logo. Read-only: replaced and removed at
    /// `…/theme/logo`, kept by a `PUT` of the theme.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo: Option<String>,
    /// The SHA-256 of the organization's panel picture. Read-only, like `logo`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel: Option<String>,
}

impl From<&OrganizationTheme> for OrganizationThemeRepresentation {
    fn from(theme: &OrganizationTheme) -> Self {
        Self {
            layout: theme.layout.map(Into::into),
            seed: theme.seed.as_ref().map(|seed| seed.as_str().to_owned()),
            logo: shown(theme.logo.as_ref()),
            panel: shown(theme.panel.as_ref()),
        }
    }
}

impl OrganizationThemeRepresentation {
    /// `theme` with the layout and colour given here; its images are kept.
    pub fn apply(self, theme: OrganizationTheme) -> Validated<OrganizationTheme> {
        let seed = seed(self.seed.as_deref());
        let applied = OrganizationTheme {
            layout: self.layout.map(Into::into),
            seed: seed.as_ref().ok().cloned().flatten(),
            ..theme
        };
        validated(applied, seed.err())
    }
}

#[cfg(test)]
mod tests {
    use kc_model::realm::{ImageSlots, Layout};
    use kc_model::validation::FieldPath;
    use kc_model::{ImageDigest, ImageSlot};

    use super::*;
    use crate::vocabulary::field;

    const TEAL: &str = "#0f766e";

    #[test]
    fn layout_and_colour_are_set_and_images_kept() {
        let logo = ImageDigest::parse(&"a".repeat(64)).unwrap();
        let theme = OrganizationTheme::default().with_image(ImageSlot::Logo, Some(logo.clone()));
        let applied = OrganizationThemeRepresentation {
            layout: Some(LayoutRepresentation::Minimal),
            seed: Some(TEAL.to_owned()),
            logo: None,
            panel: Some("b".repeat(64)),
        }
        .apply(theme)
        .unwrap();
        assert_eq!(applied.layout, Some(Layout::Minimal));
        assert_eq!(applied.logo, Some(logo.clone()));
        assert_eq!(applied.panel, None);
        let shown = OrganizationThemeRepresentation::from(&applied);
        assert_eq!(shown.seed.as_deref(), Some(TEAL));
        assert_eq!(shown.logo, Some(logo.as_str().to_owned()));
    }

    #[test]
    fn an_empty_theme_leaves_everything_to_the_realm() {
        let applied = OrganizationThemeRepresentation::default()
            .apply(OrganizationTheme::default())
            .unwrap();
        assert!(applied.is_unset());
        let refused = OrganizationThemeRepresentation {
            seed: Some("teal".to_owned()),
            ..OrganizationThemeRepresentation::default()
        }
        .apply(OrganizationTheme::default())
        .unwrap_err();
        assert_eq!(
            refused
                .iter()
                .map(|refusal| refusal.at().clone())
                .collect::<Vec<_>>(),
            [FieldPath::from(field::SEED)]
        );
    }
}
