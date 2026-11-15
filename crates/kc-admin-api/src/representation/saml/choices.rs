use kc_model::{Alias, AssertionCipher, NameIdFormat, SamlEndpoints};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

/// A service's endpoints, one per binding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SamlEndpointsRepresentation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post: Option<Url>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect: Option<Url>,
}

/// Which `NameID` format responses use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "policy",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum NameIdPolicyRepresentation {
    /// The format the request asks for, `default` when it asks for none.
    Requested {
        #[serde(default)]
        default: NameIdFormat,
    },
    /// `format`, whatever the request asks for.
    Forced { format: NameIdFormat },
}

impl Default for NameIdPolicyRepresentation {
    fn default() -> Self {
        Self::Requested {
            default: NameIdFormat::default(),
        }
    }
}

/// Whether the provider's requests must be signed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "requirement",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum RequestSigningRepresentation {
    #[default]
    Optional,
    /// Signed with the key of one of `certificates` (standard base64 of the DER).
    Required { certificates: Vec<String> },
}

/// Whether assertions are encrypted for the provider.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "state",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum AssertionEncryptionRepresentation {
    #[default]
    Disabled,
    /// For the provider's RSA `certificate` (standard base64 of the DER), with AES-GCM.
    Enabled {
        certificate: String,
        #[serde(default)]
        method: AssertionCipher,
    },
}

/// Whether users may sign in to the provider from the realm without its request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "state",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum IdpInitiatedRepresentation {
    #[default]
    Disabled,
    /// At the realm's URL named `name`.
    Enabled {
        name: Alias,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay_state: Option<String>,
    },
}

impl From<&SamlEndpoints> for SamlEndpointsRepresentation {
    fn from(endpoints: &SamlEndpoints) -> Self {
        Self {
            post: endpoints.post.clone(),
            redirect: endpoints.redirect.clone(),
        }
    }
}

impl From<SamlEndpointsRepresentation> for SamlEndpoints {
    fn from(endpoints: SamlEndpointsRepresentation) -> Self {
        Self {
            post: endpoints.post,
            redirect: endpoints.redirect,
        }
    }
}
