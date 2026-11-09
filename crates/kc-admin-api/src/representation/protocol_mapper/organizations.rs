use std::collections::BTreeSet;

use kc_model::{OrganizationDetail, OrganizationFormat};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "style", rename_all = "snake_case", deny_unknown_fields)]
pub enum OrganizationFormatRepresentation {
    /// An array of aliases.
    #[default]
    Aliases,
    /// An object keyed by alias; each organization's entry holds `details`.
    Detailed {
        #[serde(default)]
        details: BTreeSet<OrganizationDetailRepresentation>,
    },
}

/// What an organization's entry in a detailed claim holds.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OrganizationDetailRepresentation {
    /// The organization's id, as `id`.
    Id,
    /// The organization's attributes, each as a member of its own.
    Attributes,
    /// The paths of the organization's groups the user is a direct member of, as `groups`.
    Groups,
    /// The roles the organization's groups grant the token, as `realm_access` and
    /// `resource_access`.
    Roles,
}

impl From<OrganizationDetail> for OrganizationDetailRepresentation {
    fn from(detail: OrganizationDetail) -> Self {
        match detail {
            OrganizationDetail::Id => Self::Id,
            OrganizationDetail::Attributes => Self::Attributes,
            OrganizationDetail::Groups => Self::Groups,
            OrganizationDetail::Roles => Self::Roles,
        }
    }
}

impl From<OrganizationDetailRepresentation> for OrganizationDetail {
    fn from(detail: OrganizationDetailRepresentation) -> Self {
        match detail {
            OrganizationDetailRepresentation::Id => Self::Id,
            OrganizationDetailRepresentation::Attributes => Self::Attributes,
            OrganizationDetailRepresentation::Groups => Self::Groups,
            OrganizationDetailRepresentation::Roles => Self::Roles,
        }
    }
}

impl From<OrganizationFormat> for OrganizationFormatRepresentation {
    fn from(format: OrganizationFormat) -> Self {
        match format {
            OrganizationFormat::Aliases => Self::Aliases,
            OrganizationFormat::Detailed { details } => Self::Detailed {
                details: details.into_iter().map(Into::into).collect(),
            },
        }
    }
}

impl From<OrganizationFormatRepresentation> for OrganizationFormat {
    fn from(format: OrganizationFormatRepresentation) -> Self {
        match format {
            OrganizationFormatRepresentation::Aliases => Self::Aliases,
            OrganizationFormatRepresentation::Detailed { details } => Self::Detailed {
                details: details.into_iter().map(Into::into).collect(),
            },
        }
    }
}
