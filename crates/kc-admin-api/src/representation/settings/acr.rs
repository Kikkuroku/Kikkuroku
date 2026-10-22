use kc_model::{AcrLevels, Realm};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::error::FieldErrors;
use crate::vocabulary::settings;

/// The realm's `acr` values and the levels of authentication they stand for; clients may map
/// their own.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct AcrLevelsRepresentation {
    pub acr_levels: AcrLevels,
}

impl SettingsGroup for AcrLevelsRepresentation {
    const SEGMENT: &'static str = settings::ACR_LEVELS;

    fn read(realm: &Realm) -> Self {
        Self {
            acr_levels: realm.acr_levels.clone(),
        }
    }

    fn apply(self, realm: Realm) -> Result<Realm, FieldErrors> {
        Ok(Realm {
            acr_levels: self.acr_levels,
            ..realm
        })
    }
}
