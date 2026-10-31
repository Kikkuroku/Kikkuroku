use kc_model::ScopeBinding;
use kc_model::realm::CibaDeliveryMode;
use kc_model::{
    ClientCiba, ContentEncryptionAlgorithm, JweAlgorithms, KeyManagementAlgorithm,
    RequestObjectRequirement, RequestObjects,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::representation::{SigningAlgorithm, yes};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScopeBindingRepresentation {
    /// Always applied.
    Default,
    /// Applied when requested.
    Optional,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct RequestObjectsRepresentation {
    /// Every authorization request comes as a request object, directly or pushed.
    pub required: bool,
    /// The only algorithm they may be signed with; `None`: any asymmetric one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_algorithm: Option<SigningAlgorithm>,
    /// The only algorithms they may be encrypted for the realm with, when encrypted; `None`:
    /// any supported ones.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encryption: Option<EncryptionRepresentation>,
}

/// How content is encrypted: the JWE `alg` and `enc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EncryptionRepresentation {
    pub key_management: KeyManagementAlgorithm,
    /// `A128CBC-HS256` when absent.
    #[serde(default)]
    pub content: ContentEncryptionAlgorithm,
}

impl From<JweAlgorithms> for EncryptionRepresentation {
    fn from(algorithms: JweAlgorithms) -> Self {
        Self {
            key_management: algorithms.key_management,
            content: algorithms.content,
        }
    }
}

impl From<EncryptionRepresentation> for JweAlgorithms {
    fn from(encryption: EncryptionRepresentation) -> Self {
        Self {
            key_management: encryption.key_management,
            content: encryption.content,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ClientCibaRepresentation {
    /// `None`: the realm's mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_mode: Option<CibaDeliveryMode>,
    /// Where the ping mode tells the client that a request was decided.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notification_endpoint: Option<Url>,
}

impl From<&ClientCiba> for ClientCibaRepresentation {
    fn from(ciba: &ClientCiba) -> Self {
        Self {
            delivery_mode: ciba.delivery_mode,
            notification_endpoint: ciba.notification_endpoint.clone(),
        }
    }
}

impl From<ClientCibaRepresentation> for ClientCiba {
    fn from(ciba: ClientCibaRepresentation) -> Self {
        Self {
            delivery_mode: ciba.delivery_mode,
            notification_endpoint: ciba.notification_endpoint,
        }
    }
}

impl From<RequestObjects> for RequestObjectsRepresentation {
    fn from(objects: RequestObjects) -> Self {
        Self {
            required: objects.requirement == RequestObjectRequirement::Required,
            signing_algorithm: objects.signing_algorithm.map(Into::into),
            encryption: objects.encryption.map(Into::into),
        }
    }
}

impl From<RequestObjectsRepresentation> for RequestObjects {
    fn from(objects: RequestObjectsRepresentation) -> Self {
        Self {
            requirement: if objects.required {
                RequestObjectRequirement::Required
            } else {
                RequestObjectRequirement::Optional
            },
            signing_algorithm: objects.signing_algorithm.map(Into::into),
            encryption: objects.encryption.map(Into::into),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExchangedRefreshTokensRepresentation {
    #[default]
    Disabled,
    SameSession,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImpersonationRepresentation {
    #[default]
    Disabled,
    Enabled,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PostLogoutRedirectsRepresentation {
    #[default]
    Listed,
    AlsoRedirectUris,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessTokenProfileRepresentation {
    #[default]
    Standard,
    KeycloakCompatible,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessTokenFormatRepresentation {
    #[default]
    Full,
    /// Only claims of mappers targeting lightweight tokens.
    Lightweight,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BackchannelLogoutRepresentation {
    pub url: Url,
    /// Include `sid` in logout tokens.
    #[serde(default = "yes")]
    pub session_required: bool,
    #[serde(default)]
    pub revoke_offline_sessions: bool,
}

impl From<ScopeBinding> for ScopeBindingRepresentation {
    fn from(binding: ScopeBinding) -> Self {
        match binding {
            ScopeBinding::Default => Self::Default,
            ScopeBinding::Optional => Self::Optional,
        }
    }
}

impl From<ScopeBindingRepresentation> for ScopeBinding {
    fn from(binding: ScopeBindingRepresentation) -> Self {
        match binding {
            ScopeBindingRepresentation::Default => Self::Default,
            ScopeBindingRepresentation::Optional => Self::Optional,
        }
    }
}
