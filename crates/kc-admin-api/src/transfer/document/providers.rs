use std::collections::BTreeMap;

use kc_model::realm::SignatureAlgorithm;
use kc_model::{AdminRoleMapping, Alias, LoginVisibility, MapperName, Secret, SyncMode};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::representation::{
    IdpMappingRepresentation, ProviderAuthenticationRepresentation, ProviderConfigRepresentation,
    yes,
};

use super::roles::RoleRef;

/// An identity provider with its mappers. Flows are named by alias; they are not part of
/// documents, so the realm must hold them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdentityProviderDocument {
    pub alias: Alias,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub trust_email: bool,
    #[serde(default)]
    pub store_token: bool,
    #[serde(default)]
    pub visibility: LoginVisibility,
    #[serde(default)]
    pub sync_mode: SyncMode,
    #[serde(default)]
    pub admin_roles: AdminRoleMapping,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_broker_login_flow: Option<Alias>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_broker_login_flow: Option<Alias>,
    pub config: ProviderConfigRepresentation<ProviderAuthenticationDocument>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mappers: BTreeMap<MapperName, IdpMapperDocument>,
}

/// How the realm authenticates to an identity provider. Unlike the admin API's representation,
/// a document carries the secret, in plain text as the provider takes it; without one, a
/// provider the realm holds keeps its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProviderAuthenticationDocument {
    ClientSecretBasic {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret: Option<Secret>,
    },
    ClientSecretPost {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret: Option<Secret>,
    },
    PrivateKeyJwt {
        algorithm: SignatureAlgorithm,
    },
    #[serde(rename_all = "camelCase")]
    SignedClientSecret {
        issuer: String,
        key_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_key: Option<Secret>,
    },
}

impl From<ProviderAuthenticationDocument> for ProviderAuthenticationRepresentation {
    fn from(document: ProviderAuthenticationDocument) -> Self {
        let plain = |secret: Option<Secret>| secret.map(|secret| secret.expose().to_owned());
        match document {
            ProviderAuthenticationDocument::ClientSecretBasic { secret } => {
                Self::ClientSecretBasic {
                    secret: plain(secret),
                }
            }
            ProviderAuthenticationDocument::ClientSecretPost { secret } => Self::ClientSecretPost {
                secret: plain(secret),
            },
            ProviderAuthenticationDocument::PrivateKeyJwt { algorithm } => {
                Self::PrivateKeyJwt { algorithm }
            }
            ProviderAuthenticationDocument::SignedClientSecret {
                issuer,
                key_id,
                private_key,
            } => Self::SignedClientSecret {
                issuer,
                key_id,
                private_key: plain(private_key),
            },
        }
    }
}

/// An identity provider mapper, named by its key; the role it grants by natural key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IdpMapperDocument {
    /// Roles by name, groups by path.
    pub mapping: IdpMappingRepresentation<RoleRef, String>,
    /// The provider's sync mode without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_mode: Option<SyncMode>,
}
