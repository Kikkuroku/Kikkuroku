use kc_model::realm::{ImageSlots, ThemeSettings};
use kc_model::{ImageDigest, ImageOwner, ImageSlot, Organization, OrganizationId};

use crate::context::RealmRequest;
use crate::error::ApiError;

/// The settings pages show and whose images they are: the realm's, or an enabled
/// organization's over them. An organization that is gone or disabled shows the realm's.
pub(super) struct Shown {
    pub(super) settings: ThemeSettings,
    organization: Option<Organization>,
}

impl Shown {
    pub(super) async fn of(
        request: &RealmRequest,
        organization: Option<OrganizationId>,
    ) -> Result<Self, ApiError> {
        let organization = match organization {
            Some(id) => request
                .tx
                .organizations()
                .get(request.realm.context(), id)
                .await?
                .filter(|organization| organization.enabled),
            None => None,
        };
        Ok(Self::over(&request.realm.theme, organization))
    }

    fn over(realm: &ThemeSettings, organization: Option<Organization>) -> Self {
        Self {
            settings: organization
                .as_ref()
                .map_or_else(|| realm.clone(), |shown| shown.theme.over(realm)),
            organization,
        }
    }

    /// The image in `slot` and whose it is: the organization's own, else the realm's.
    pub(super) fn image<'a>(
        &'a self,
        realm: &'a ThemeSettings,
        slot: ImageSlot,
    ) -> Option<(ImageOwner, &'a ImageDigest)> {
        let own = self.organization.as_ref().and_then(|organization| {
            organization
                .theme
                .image(slot)
                .map(|image| (ImageOwner::Organization(organization.id), image))
        });
        own.or_else(|| realm.image(slot).map(|image| (ImageOwner::Realm, image)))
    }
}

#[cfg(test)]
mod tests {
    use kc_model::realm::{Layout, SeedColor};
    use kc_model::{OrganizationTheme, RealmId, TenantContext, TenantId};

    use super::*;

    fn digest(letter: char) -> ImageDigest {
        ImageDigest::parse(&letter.to_string().repeat(64)).unwrap()
    }

    fn organization(theme: OrganizationTheme) -> Organization {
        Organization {
            theme,
            ..Organization::new(
                OrganizationId::generate(),
                TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
                "Acme",
                "acme".parse().unwrap(),
            )
        }
    }

    #[test]
    fn an_organization_s_images_win_and_the_realm_s_fill_in() {
        let realm = ThemeSettings {
            layout: Layout::Centered,
            ..ThemeSettings::default()
        }
        .with_image(ImageSlot::Logo, Some(digest('a')))
        .with_image(ImageSlot::Panel, Some(digest('b')));
        let acme = organization(
            OrganizationTheme {
                seed: Some(SeedColor::parse("#0f766e").unwrap()),
                ..OrganizationTheme::default()
            }
            .with_image(ImageSlot::Logo, Some(digest('c'))),
        );
        let id = acme.id;

        let shown = Shown::over(&realm, Some(acme));

        assert_eq!(shown.settings.layout, Layout::Centered);
        assert_eq!(
            shown.image(&realm, ImageSlot::Logo),
            Some((ImageOwner::Organization(id), &digest('c')))
        );
        assert_eq!(
            shown.image(&realm, ImageSlot::Panel),
            Some((ImageOwner::Realm, &digest('b')))
        );
    }

    #[test]
    fn without_an_organization_the_realm_s_theme_shows() {
        let realm = ThemeSettings::default().with_image(ImageSlot::Logo, Some(digest('a')));
        let shown = Shown::over(&realm, None);
        assert_eq!(shown.settings, realm);
        assert_eq!(
            shown.image(&realm, ImageSlot::Logo),
            Some((ImageOwner::Realm, &digest('a')))
        );
        assert_eq!(shown.image(&realm, ImageSlot::Panel), None);
    }
}
