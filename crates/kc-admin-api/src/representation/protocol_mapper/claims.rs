use kc_model::{Claim, ClaimPath, ClaimType};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UserPropertyRepresentation {
    Id,
    Username,
    Email,
    EmailVerified,
    FirstName,
    LastName,
    /// Milliseconds since the epoch.
    CreatedAt,
}

/// Where and how a value is written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimRepresentation {
    pub path: ClaimPath,
    #[serde(rename = "type", default)]
    pub claim_type: ClaimTypeRepresentation,
    /// Values form an array, merged with values other mappers wrote to the same claim.
    #[serde(default)]
    pub multivalued: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClaimTypeRepresentation {
    #[default]
    String,
    Long,
    Int,
    Boolean,
    Json,
}

impl From<&Claim> for ClaimRepresentation {
    fn from(claim: &Claim) -> Self {
        Self {
            path: claim.path.clone(),
            claim_type: claim.claim_type.into(),
            multivalued: claim.multivalued,
        }
    }
}

impl From<ClaimRepresentation> for Claim {
    fn from(claim: ClaimRepresentation) -> Self {
        Self {
            path: claim.path,
            claim_type: claim.claim_type.into(),
            multivalued: claim.multivalued,
        }
    }
}

impl From<ClaimType> for ClaimTypeRepresentation {
    fn from(claim_type: ClaimType) -> Self {
        match claim_type {
            ClaimType::String => Self::String,
            ClaimType::Long => Self::Long,
            ClaimType::Int => Self::Int,
            ClaimType::Boolean => Self::Boolean,
            ClaimType::Json => Self::Json,
        }
    }
}

impl From<ClaimTypeRepresentation> for ClaimType {
    fn from(claim_type: ClaimTypeRepresentation) -> Self {
        match claim_type {
            ClaimTypeRepresentation::String => Self::String,
            ClaimTypeRepresentation::Long => Self::Long,
            ClaimTypeRepresentation::Int => Self::Int,
            ClaimTypeRepresentation::Boolean => Self::Boolean,
            ClaimTypeRepresentation::Json => Self::Json,
        }
    }
}
