use serde::{Deserialize, Serialize};

use crate::realm::{ImageSlots, Layout, SeedColor, ThemeSettings};
use crate::theme_image::{ImageDigest, ImageSlot};

/// An organization's look at logins for it, over its realm's: what it leaves unset is the
/// realm's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OrganizationTheme {
    pub layout: Option<Layout>,
    pub seed: Option<SeedColor>,
    pub logo: Option<ImageDigest>,
    pub panel: Option<ImageDigest>,
}

impl OrganizationTheme {
    /// Whether the organization leaves every setting to its realm.
    pub fn is_unset(&self) -> bool {
        *self == Self::default()
    }

    /// The realm's settings with the organization's in their place.
    #[must_use]
    pub fn over(&self, realm: &ThemeSettings) -> ThemeSettings {
        ThemeSettings {
            layout: self.layout.unwrap_or(realm.layout),
            seed: self.seed.clone().or_else(|| realm.seed.clone()),
            logo: self.logo.clone().or_else(|| realm.logo.clone()),
            panel: self.panel.clone().or_else(|| realm.panel.clone()),
        }
    }
}

impl ImageSlots for OrganizationTheme {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(letter: char) -> ImageDigest {
        ImageDigest::parse(&letter.to_string().repeat(64)).unwrap()
    }

    #[test]
    fn what_the_organization_sets_wins_and_the_rest_is_the_realm_s() {
        let realm = ThemeSettings {
            layout: Layout::Centered,
            seed: Some(SeedColor::parse("#0f766e").unwrap()),
            logo: Some(digest('a')),
            panel: Some(digest('b')),
        };
        let organization = OrganizationTheme {
            seed: Some(SeedColor::parse("#b3261e").unwrap()),
            ..OrganizationTheme::default()
        }
        .with_image(ImageSlot::Logo, Some(digest('c')));

        let shown = organization.over(&realm);

        assert_eq!(shown.layout, Layout::Centered);
        assert_eq!(shown.seed, organization.seed);
        assert_eq!(shown.logo, Some(digest('c')));
        assert_eq!(shown.panel, Some(digest('b')));
        assert!(!organization.is_unset());
    }

    #[test]
    fn an_unset_theme_shows_the_realm_s_as_it_is() {
        let realm = ThemeSettings {
            layout: Layout::Minimal,
            ..ThemeSettings::default()
        };
        assert!(OrganizationTheme::default().is_unset());
        assert_eq!(OrganizationTheme::default().over(&realm), realm);
    }
}
