use std::num::{NonZeroU32, NonZeroU64};

use kc_model::{ClientInitialAccess, ClientInitialAccessId, Secret, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// What an initial access token allows: registering up to `count` clients dynamically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct InitialAccessRepresentation {
    pub id: ClientInitialAccessId,
    pub created_at: Timestamp,
    pub expires_at: Option<Timestamp>,
    pub count: NonZeroU32,
    pub remaining: u32,
}

impl From<&ClientInitialAccess> for InitialAccessRepresentation {
    fn from(access: &ClientInitialAccess) -> Self {
        Self {
            id: access.id,
            created_at: access.created_at,
            expires_at: access.expires_at,
            count: access.count,
            remaining: access.remaining,
        }
    }
}

/// A new initial access token.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NewInitialAccess {
    /// Unset: the token never expires.
    #[serde(default)]
    pub expires_in_seconds: Option<NonZeroU64>,
    /// How many clients the token may register.
    #[serde(default = "one")]
    pub count: NonZeroU32,
}

fn one() -> NonZeroU32 {
    NonZeroU32::MIN
}

/// A new initial access token with the token itself, shown only here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct IssuedInitialAccess {
    #[serde(flatten)]
    pub access: InitialAccessRepresentation,
    /// For `Authorization: Bearer` at client registration.
    pub token: Secret,
}
