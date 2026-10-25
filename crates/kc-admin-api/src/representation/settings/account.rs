use kc_model::realm::AccountSettings;
use kc_model::validation::{Validated, validated};
use kc_model::{AcrValue, Realm, Refused};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::representation::{from_seconds, positive, seconds};
use crate::violation::Refusal;
use crate::vocabulary::{field, settings};

/// What the account API asks of users before sensitive operations, such as deleting the
/// account: an authentication at most `reauthenticationSeconds` old in the token's session,
/// reaching the level of `level` when set (RFC 9470 step-up).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountSettingsRepresentation {
    pub reauthentication_seconds: u64,
    /// An `acr` value the realm maps to a level, or a level as a number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<AcrValue>,
}

impl SettingsGroup for AccountSettingsRepresentation {
    const SEGMENT: &'static str = settings::ACCOUNT;

    fn read(realm: &Realm) -> Self {
        Self {
            reauthentication_seconds: seconds(realm.account.reauthentication),
            level: realm.account.level.clone(),
        }
    }

    fn apply(self, realm: Realm) -> Validated<Realm> {
        let unknown_level = self
            .level
            .as_ref()
            .filter(|acr| realm.acr_levels.level_of(acr).is_none())
            .map(|_| Refused::new(field::LEVEL, Refusal::UnmappedAcr));
        let refusals = [
            positive(field::REAUTHENTICATION, self.reauthentication_seconds),
            unknown_level,
        ];
        let account = AccountSettings {
            reauthentication: from_seconds(self.reauthentication_seconds),
            level: self.level,
        };
        validated(Realm { account, ..realm }, refusals.into_iter().flatten())
    }
}
