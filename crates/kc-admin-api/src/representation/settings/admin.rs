use kc_model::realm::{AdminSettings, StepUpPolicy};
use kc_model::validation::{Validated, validated};
use kc_model::{AcrValue, FieldPath, Invalid, Realm, Refused};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::representation::{from_seconds, seconds};
use crate::violation::Refusal;
use crate::vocabulary::{field, settings};

/// What the admin API asks of the realm's administrators before they change anything through
/// it. With `stepUp`, a change needs an authentication at most `reauthenticationSeconds` old in
/// the token's session, reaching `level` when set; otherwise it answers 401 with an
/// `insufficient_user_authentication` challenge (RFC 9470). Reading needs nothing more, and
/// service accounts are never asked. Without `stepUp`, nothing is asked.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdminSettingsRepresentation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up: Option<StepUpRepresentation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StepUpRepresentation {
    pub reauthentication_seconds: u64,
    /// An `acr` value the realm maps to a level, or a level as a number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<AcrValue>,
}

impl SettingsGroup for AdminSettingsRepresentation {
    const SEGMENT: &'static str = settings::ADMIN;

    fn read(realm: &Realm) -> Self {
        Self {
            step_up: realm
                .admin
                .step_up
                .as_ref()
                .map(|policy| StepUpRepresentation {
                    reauthentication_seconds: seconds(policy.reauthentication),
                    level: policy.level.clone(),
                }),
        }
    }

    fn apply(self, realm: Realm) -> Validated<Realm> {
        let at = |member| FieldPath::from(field::STEP_UP).at(member);
        let refusals: Vec<Refused> = self
            .step_up
            .iter()
            .flat_map(|step_up| {
                let unknown_level = step_up
                    .level
                    .as_ref()
                    .filter(|acr| realm.acr_levels.level_of(acr).is_none())
                    .map(|_| Refused::new(at(field::LEVEL), Refusal::UnmappedAcr));
                let not_positive = (step_up.reauthentication_seconds == 0)
                    .then(|| Refused::new(at(field::REAUTHENTICATION), Invalid::NotPositive));
                [not_positive, unknown_level]
            })
            .flatten()
            .collect();
        let admin = AdminSettings {
            step_up: self.step_up.map(|step_up| StepUpPolicy {
                reauthentication: from_seconds(step_up.reauthentication_seconds),
                level: step_up.level,
            }),
        };
        validated(Realm { admin, ..realm }, refusals)
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{RealmId, TenantContext, TenantId};

    use super::*;

    fn realm() -> Realm {
        Realm::new(
            RealmId::generate(),
            TenantContext::new(TenantId::generate()),
            "acme".parse().unwrap(),
        )
    }

    #[test]
    fn step_ups_need_a_positive_age_and_a_mapped_level() {
        let asked = AdminSettingsRepresentation {
            step_up: Some(StepUpRepresentation {
                reauthentication_seconds: 600,
                level: Some("2".parse().unwrap()),
            }),
        };
        let applied = asked.clone().apply(realm()).unwrap();
        assert_eq!(AdminSettingsRepresentation::read(&applied), asked);
        assert_eq!(
            AdminSettingsRepresentation::read(&realm()),
            AdminSettingsRepresentation::default()
        );

        let refused = AdminSettingsRepresentation {
            step_up: Some(StepUpRepresentation {
                reauthentication_seconds: 0,
                level: Some("gold".parse().unwrap()),
            }),
        }
        .apply(realm())
        .unwrap_err();
        let fields: Vec<String> = refused
            .iter()
            .map(|refused| refused.at().to_string())
            .collect();
        assert_eq!(fields, ["stepUp.reauthenticationSeconds", "stepUp.level"]);
    }
}
