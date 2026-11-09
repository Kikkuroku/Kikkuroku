use super::AuthorizationDocument;
use std::collections::BTreeMap;

use kc_model::{
    CertificateIdentity, ClientIdentifier, MapperName, ProvidedSecret, ScopeName, SecretHash,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::representation::{
    ClientAuthenticationRepresentation, ConsentRepresentation, OidcRepresentation,
    SamlRepresentation, ScopeBindingRepresentation, ScopeParameterRepresentation, yes,
};

use super::roles::{MapperDocument, RoleDocument, RoleRefs};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientScopeDocument {
    pub name: ScopeName,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub consent: ConsentRepresentation,
    #[serde(default = "yes")]
    pub include_in_token_scope: bool,
    /// What an argument names when the scope is requested as `name:argument`.
    #[serde(default)]
    pub parameter: ScopeParameterRepresentation,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub protocol_mappers: BTreeMap<MapperName, MapperDocument>,
    #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
    pub scope_mappings: RoleRefs,
}

/// A client with its roles, mappers and scope mappings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientDocument {
    pub client_id: ClientIdentifier,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub authentication: ClientAuthenticationDocument,
    /// OpenID Connect settings; unset for a SAML client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcRepresentation>,
    /// Makes the client a SAML 2.0 service provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saml: Option<SamlRepresentation>,
    #[serde(default)]
    pub root_url: Option<Url>,
    #[serde(default)]
    pub home_url: Option<Url>,
    #[serde(default)]
    pub consent_required: bool,
    #[serde(default)]
    pub full_scope_allowed: bool,
    /// Client scopes by name. Unset: the realm's default scopes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_scopes: Option<BTreeMap<ScopeName, ScopeBindingRepresentation>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub protocol_mappers: BTreeMap<MapperName, MapperDocument>,
    #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
    pub scope_mappings: RoleRefs,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<RoleDocument>,
    /// Roles of the service account; only for clients using the client credentials grant.
    #[serde(default, skip_serializing_if = "RoleRefs::is_empty")]
    pub service_account_roles: RoleRefs,
    /// The client's authorization as resource server; an OpenID Connect client without it acts
    /// as none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<AuthorizationDocument>,
}

/// How a client authenticates. Unlike the admin API's representation, a document carries the
/// secret of a client using one, in plain text or hashed; without one, a client the realm holds
/// keeps its secret.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "method",
    rename_all = "snake_case",
    deny_unknown_fields,
    rename_all_fields = "camelCase"
)]
pub enum ClientAuthenticationDocument {
    #[default]
    #[serde(rename = "none")]
    Public,
    ClientSecret {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret: Option<SecretDocument>,
    },
    PrivateKeyJwt {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks_uri: Option<Url>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks: Option<Value>,
    },
    TlsClientAuth {
        identity: CertificateIdentity,
    },
    SelfSignedTlsClientAuth {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks_uri: Option<Url>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        jwks: Option<Value>,
    },
}

/// A client secret: at least 32 characters in plain text, or `{"hash"}` as exported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum SecretDocument {
    Plain(ProvidedSecret),
    Hashed(HashedSecret),
}

/// A client secret's hash in PHC string format, as the server stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HashedSecret {
    pub hash: SecretHash,
}

impl ClientAuthenticationDocument {
    /// The admin API's representation; a hashed secret is not part of it.
    pub(crate) fn representation(&self) -> ClientAuthenticationRepresentation {
        match self.clone() {
            Self::Public => ClientAuthenticationRepresentation::Public,
            Self::ClientSecret { secret } => ClientAuthenticationRepresentation::ClientSecret {
                secret_expires_at: None,
                previous_secret_expires_at: None,
                secret: match secret {
                    Some(SecretDocument::Plain(secret)) => Some(secret),
                    Some(SecretDocument::Hashed(_)) | None => None,
                },
            },
            Self::PrivateKeyJwt { jwks_uri, jwks } => {
                ClientAuthenticationRepresentation::PrivateKeyJwt { jwks_uri, jwks }
            }
            Self::TlsClientAuth { identity } => {
                ClientAuthenticationRepresentation::TlsClientAuth { identity }
            }
            Self::SelfSignedTlsClientAuth { jwks_uri, jwks } => {
                ClientAuthenticationRepresentation::SelfSignedTlsClientAuth { jwks_uri, jwks }
            }
        }
    }

    pub(crate) fn secret_hash(&self) -> Option<&SecretHash> {
        match self {
            Self::ClientSecret {
                secret: Some(SecretDocument::Hashed(hashed)),
            } => Some(&hashed.hash),
            _ => None,
        }
    }
}
