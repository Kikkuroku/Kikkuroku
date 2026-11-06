use kc_model::validation::{Refused, Validated, validated};
use kc_model::{
    Alias, Invalid, ProviderId, RealmContext, RequiredAction, RequiredActionId, StringMap,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::violation::Refusal;
use crate::vocabulary::field;

/// How far after the realm's last required action a registered one runs, unless it names its
/// priority.
const PRIORITY_STEP: i32 = 10;

/// A required action of the realm. The alias, name and provider are read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RequiredActionRepresentation {
    pub alias: Alias,
    pub name: String,
    pub provider: ProviderId,
    pub enabled: bool,
    /// Assigned to every new user.
    pub default_action: bool,
    /// Lower runs first.
    pub priority: i32,
    #[serde(default, skip_serializing_if = "StringMap::is_empty")]
    pub config: StringMap,
}

/// What can change about a required action.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequiredActionChange {
    pub enabled: bool,
    #[serde(default)]
    pub default_action: bool,
    pub priority: i32,
    #[serde(default)]
    pub config: StringMap,
}

/// A required action to register in the realm: of a provider the server offers, or of one of
/// the realm's installations performing required actions.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequiredActionRegistration {
    pub alias: Alias,
    pub name: String,
    pub provider: ProviderId,
    pub enabled: bool,
    /// Assigned to every new user.
    #[serde(default)]
    pub default_action: bool,
    /// Lower runs first; after the realm's other actions when not given.
    #[serde(default)]
    pub priority: Option<i32>,
    #[serde(default)]
    pub config: StringMap,
}

impl From<&RequiredAction> for RequiredActionRepresentation {
    fn from(action: &RequiredAction) -> Self {
        Self {
            alias: action.alias.clone(),
            name: action.name.clone(),
            provider: action.provider.clone(),
            enabled: action.enabled,
            default_action: action.default_action,
            priority: action.priority,
            config: action.config.clone(),
        }
    }
}

impl RequiredActionChange {
    pub fn apply(self, action: RequiredAction) -> Validated<RequiredAction> {
        let errors = (self.default_action && !self.enabled)
            .then(|| Refused::new(field::DEFAULT_ACTION, Refusal::DefaultDisabled));
        validated(
            RequiredAction {
                enabled: self.enabled,
                default_action: self.default_action,
                priority: self.priority,
                config: self.config,
                ..action
            },
            errors,
        )
    }
}

impl RequiredActionRegistration {
    /// The action of `realm`, after `last`, the realm's highest priority, unless it names its
    /// priority.
    pub fn action(
        self,
        id: RequiredActionId,
        realm: RealmContext,
        last: Option<i32>,
    ) -> Validated<RequiredAction> {
        let errors = [
            (self.default_action && !self.enabled)
                .then(|| Refused::new(field::DEFAULT_ACTION, Refusal::DefaultDisabled)),
            self.name
                .trim()
                .is_empty()
                .then(|| Refused::new(field::NAME, Invalid::Required)),
        ];
        let priority = self
            .priority
            .or_else(|| last.map(|last| last.saturating_add(PRIORITY_STEP)))
            .unwrap_or_default();
        validated(
            RequiredAction {
                enabled: self.enabled,
                default_action: self.default_action,
                priority,
                config: self.config,
                ..RequiredAction::new(id, realm, self.alias, self.name, self.provider)
            },
            errors.into_iter().flatten(),
        )
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{RealmId, TenantContext, TenantId};

    use super::*;

    fn registration(priority: Option<i32>) -> RequiredActionRegistration {
        RequiredActionRegistration {
            alias: Alias::parse("acme-notice").unwrap(),
            name: "Accept the notice".to_owned(),
            provider: ProviderId::parse("acme-notice").unwrap(),
            enabled: true,
            default_action: false,
            priority,
            config: StringMap::new(),
        }
    }

    #[test]
    fn registered_actions_run_after_the_realm_s_others_unless_they_name_their_priority() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let after = registration(None).action(RequiredActionId::generate(), realm, Some(40));
        assert_eq!(after.map(|action| action.priority).ok(), Some(50));
        let named = registration(Some(5)).action(RequiredActionId::generate(), realm, Some(40));
        assert_eq!(named.map(|action| action.priority).ok(), Some(5));
        let unnamed = RequiredActionRegistration {
            name: " ".to_owned(),
            ..registration(None)
        };
        assert!(
            unnamed
                .action(RequiredActionId::generate(), realm, None)
                .is_err()
        );
    }
}
