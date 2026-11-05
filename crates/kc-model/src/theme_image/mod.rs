//! The images of theme settings, a realm's or an organization's: the logo and the picture of
//! the pages' panel.

mod digest;
mod format;

use serde::{Deserialize, Serialize};

pub use self::digest::ImageDigest;
pub use self::format::ImageType;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{OrganizationId, RealmId, TenantId};

/// Where the theme shows an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ImageSlot {
    /// In place of the realm's name.
    Logo,
    /// The panel's picture, in place of the palette's.
    Panel,
}

impl ImageSlot {
    pub const ALL: [Self; 2] = [Self::Logo, Self::Panel];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Logo => "logo",
            Self::Panel => "panel",
        }
    }
}

/// Whose theme settings an image is part of; it goes with its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageOwner {
    Realm,
    Organization(OrganizationId),
}

/// An image of theme settings, stored once per owner under its digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeImage {
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub owner: ImageOwner,
    pub digest: ImageDigest,
    pub image_type: ImageType,
    pub content: Vec<u8>,
}

impl ThemeImage {
    #[must_use]
    pub fn new(
        realm: RealmContext,
        owner: ImageOwner,
        digest: ImageDigest,
        image_type: ImageType,
        content: Vec<u8>,
    ) -> Self {
        Self {
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            owner,
            digest,
            image_type,
            content,
        }
    }
}

impl_realm_scoped!(ThemeImage => ThemeImage);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_serialize_by_the_names_their_paths_use() {
        for slot in ImageSlot::ALL {
            assert_eq!(
                serde_json::to_value(slot).unwrap(),
                serde_json::Value::from(slot.as_str())
            );
        }
    }
}
