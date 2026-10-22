use std::collections::BTreeMap;

use kc_model::realm::{ActionTokenLifespans, RefreshTokenPolicy, TokenSettings};
use kc_model::{Alias, Realm, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::error::{FieldError, FieldErrors, validated};
use crate::representation::{SigningAlgorithm, from_seconds, positive, seconds};
use crate::vocabulary::{field, settings};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct TokenSettingsRepresentation {
    pub signature_algorithm: SigningAlgorithm,
    pub access_token_lifespan_seconds: u64,
    pub authorization_code_lifespan_seconds: u64,
    pub login_timeout_seconds: u64,
    pub user_action_timeout_seconds: u64,
    pub refresh_tokens: RefreshTokensRepresentation,
    pub action_tokens: ActionTokensRepresentation,
    /// Tokens issued before this instant are rejected.
    pub revoked_before: Option<Timestamp>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "policy",
    rename_all = "snake_case",
    deny_unknown_fields,
    rename_all_fields = "camelCase"
)]
pub enum RefreshTokensRepresentation {
    #[default]
    Reusable,
    /// Every refresh returns a new refresh token; the presented one may be retried
    /// `max_reuse` times.
    Rotating {
        #[serde(default)]
        max_reuse: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionTokensRepresentation {
    pub admin_issued_seconds: u64,
    pub user_issued_seconds: u64,
    /// Lifespans of user-issued tokens per required action alias.
    #[serde(default)]
    pub per_action_seconds: BTreeMap<Alias, u64>,
}

impl Default for TokenSettingsRepresentation {
    fn default() -> Self {
        Self::from(&TokenSettings::default())
    }
}

impl Default for ActionTokensRepresentation {
    fn default() -> Self {
        Self::from(&ActionTokenLifespans::default())
    }
}

impl From<&TokenSettings> for TokenSettingsRepresentation {
    fn from(tokens: &TokenSettings) -> Self {
        Self {
            signature_algorithm: tokens.signature_algorithm.into(),
            access_token_lifespan_seconds: seconds(tokens.access_token_lifespan),
            authorization_code_lifespan_seconds: seconds(tokens.authorization_code_lifespan),
            login_timeout_seconds: seconds(tokens.login_timeout),
            user_action_timeout_seconds: seconds(tokens.user_action_timeout),
            refresh_tokens: match tokens.refresh_tokens {
                RefreshTokenPolicy::Reusable => RefreshTokensRepresentation::Reusable,
                RefreshTokenPolicy::Rotating { max_reuse } => {
                    RefreshTokensRepresentation::Rotating { max_reuse }
                }
            },
            action_tokens: ActionTokensRepresentation::from(&tokens.action_tokens),
            revoked_before: tokens.revoked_before,
        }
    }
}

impl From<&ActionTokenLifespans> for ActionTokensRepresentation {
    fn from(lifespans: &ActionTokenLifespans) -> Self {
        Self {
            admin_issued_seconds: seconds(lifespans.admin_issued),
            user_issued_seconds: seconds(lifespans.user_issued),
            per_action_seconds: lifespans
                .per_action
                .iter()
                .map(|(alias, lifespan)| (alias.clone(), seconds(*lifespan)))
                .collect(),
        }
    }
}

impl SettingsGroup for TokenSettingsRepresentation {
    const SEGMENT: &'static str = settings::TOKENS;

    fn read(realm: &Realm) -> Self {
        Self::from(&realm.tokens)
    }

    fn apply(self, realm: Realm) -> Result<Realm, FieldErrors> {
        let action_errors = [
            positive(field::ADMIN_ISSUED, self.action_tokens.admin_issued_seconds),
            positive(field::USER_ISSUED, self.action_tokens.user_issued_seconds),
        ]
        .into_iter()
        .flatten()
        .chain(
            self.action_tokens
                .per_action_seconds
                .iter()
                .filter_map(|(alias, lifespan)| positive(alias.as_str(), *lifespan))
                .map(|error| error.within(field::PER_ACTION)),
        )
        .map(|error| error.within(field::ACTION_TOKENS));
        let errors: Vec<FieldError> = [
            positive(
                field::ACCESS_TOKEN_LIFESPAN,
                self.access_token_lifespan_seconds,
            ),
            positive(
                field::AUTHORIZATION_CODE_LIFESPAN,
                self.authorization_code_lifespan_seconds,
            ),
            positive(field::LOGIN_TIMEOUT, self.login_timeout_seconds),
            positive(field::USER_ACTION_TIMEOUT, self.user_action_timeout_seconds),
        ]
        .into_iter()
        .flatten()
        .chain(action_errors)
        .collect();
        let tokens = TokenSettings {
            signature_algorithm: self.signature_algorithm.into(),
            access_token_lifespan: from_seconds(self.access_token_lifespan_seconds),
            authorization_code_lifespan: from_seconds(self.authorization_code_lifespan_seconds),
            login_timeout: from_seconds(self.login_timeout_seconds),
            user_action_timeout: from_seconds(self.user_action_timeout_seconds),
            refresh_tokens: match self.refresh_tokens {
                RefreshTokensRepresentation::Reusable => RefreshTokenPolicy::Reusable,
                RefreshTokensRepresentation::Rotating { max_reuse } => {
                    RefreshTokenPolicy::Rotating { max_reuse }
                }
            },
            action_tokens: ActionTokenLifespans {
                admin_issued: from_seconds(self.action_tokens.admin_issued_seconds),
                user_issued: from_seconds(self.action_tokens.user_issued_seconds),
                per_action: self
                    .action_tokens
                    .per_action_seconds
                    .into_iter()
                    .map(|(alias, lifespan)| (alias, from_seconds(lifespan)))
                    .collect(),
            },
            revoked_before: self.revoked_before,
        };
        validated(Realm { tokens, ..realm }, errors)
    }
}
