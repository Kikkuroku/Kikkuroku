mod authentication;
mod encryption;
mod named;
mod oidc;
mod registration;
mod saml;
pub(crate) mod uris;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use url::Url;

pub use self::authentication::{
    CertificateIdentity, ClientAuthentication, ClientSecret, JwksSource, StoredSecret,
};
pub use self::encryption::ClientEncryption;
pub use self::oidc::{
    AccessTokenFormat, AccessTokenProfile, BackchannelLogout, GrantType, HeadlessLogin,
    OidcSettings, PostLogoutRedirects, WebOrigins,
};
pub use self::oidc::{
    CertificateBinding, ClientCiba, ExchangedRefreshTokens, ImpersonationExchange,
    RequestObjectRequirement, RequestObjects,
};
pub use self::registration::{ClientRegistration, RegistrationAccessToken, RegistrationAuth};
pub use self::saml::{
    AssertionCipher, AssertionEncryption, IdpInitiatedSso, NameIdFormat, NameIdPolicy,
    RequestSigning, ResponseBinding, SamlBinding, SamlEndpoints, SamlSettings, SignedParts,
};
use crate::Timestamp;
use crate::acr::AcrLevels;
use crate::client_scope::ScopeBinding;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::error::ValidationError;
use crate::ids::{AuthenticationFlowId, ClientId, ClientScopeId, RealmId, RoleId, TenantId};
use crate::names::{AcrValue, ClientIdentifier};
use crate::protocol_mapper::{MapperContainer, ProtocolMappers, ScopeContainer};
use crate::realm::Realm;
use crate::resource_server::ResourceServer;

const ROOT_URL_FIELD: &str = "root url";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Client {
    pub id: ClientId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub client_id: ClientIdentifier,
    pub name: Option<String>,
    pub description: Option<String>,
    pub enabled: bool,
    pub authentication: ClientAuthentication,
    pub protocol: ClientProtocol,
    /// Base URL of the application, used to resolve relative URLs.
    pub root_url: Option<Url>,
    pub home_url: Option<Url>,
    pub consent_required: bool,
    /// When `false`, only roles in the scope mappings (own and client scopes') reach tokens.
    pub full_scope_allowed: bool,
    pub client_scopes: BTreeMap<ClientScopeId, ScopeBinding>,
    pub scope_mappings: BTreeSet<RoleId>,
    pub protocol_mappers: ProtocolMappers,
    pub browser_flow: Option<AuthenticationFlowId>,
    /// Tokens issued to this client before this instant are rejected.
    pub revoked_before: Option<Timestamp>,
    /// How the client registered itself (RFC 7591), when it did.
    #[serde(default)]
    pub registration: Option<ClientRegistration>,
}

impl Client {
    /// An enabled, public OpenID Connect client using the authorization code flow, without full
    /// scope.
    #[must_use]
    pub fn new(id: ClientId, realm: RealmContext, client_id: ClientIdentifier) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            client_id,
            name: None,
            description: None,
            enabled: true,
            authentication: ClientAuthentication::None,
            protocol: ClientProtocol::OpenIdConnect(Box::default()),
            root_url: None,
            home_url: None,
            consent_required: false,
            full_scope_allowed: false,
            client_scopes: BTreeMap::new(),
            scope_mappings: BTreeSet::new(),
            protocol_mappers: ProtocolMappers::new(),
            browser_flow: None,
            revoked_before: None,
            registration: None,
        }
    }

    /// Whether someone else may sign in to the client, or hold its tokens, as one of its users.
    pub fn allows_impersonation(&self) -> bool {
        self.oidc()
            .is_some_and(|settings| settings.impersonation == ImpersonationExchange::Enabled)
    }

    /// The client with full scope: every role of the user reaches its tokens.
    #[must_use]
    pub fn with_full_scope(self) -> Self {
        Self {
            full_scope_allowed: true,
            ..self
        }
    }

    #[must_use]
    pub fn with_authentication(self, authentication: ClientAuthentication) -> Self {
        Self {
            authentication,
            ..self
        }
    }

    #[must_use]
    pub fn with_oidc(self, settings: OidcSettings) -> Self {
        Self {
            protocol: ClientProtocol::OpenIdConnect(Box::new(settings)),
            ..self
        }
    }

    /// The client with `authorization` as its settings as resource server; a SAML client stays
    /// as it is.
    #[must_use]
    pub fn with_authorization(self, authorization: Option<ResourceServer>) -> Self {
        match self.protocol {
            ClientProtocol::OpenIdConnect(oidc) => Self {
                protocol: ClientProtocol::OpenIdConnect(Box::new(OidcSettings {
                    authorization,
                    ..*oidc
                })),
                ..self
            },
            ClientProtocol::Saml(_) => self,
        }
    }

    /// The client as a SAML service provider.
    #[must_use]
    pub fn with_saml(self, settings: SamlSettings) -> Self {
        Self {
            protocol: ClientProtocol::Saml(Box::new(settings)),
            ..self
        }
    }

    #[must_use]
    pub fn with_scope(self, scope: ClientScopeId, binding: ScopeBinding) -> Self {
        let client_scopes = self
            .client_scopes
            .into_iter()
            .chain([(scope, binding)])
            .collect();
        Self {
            client_scopes,
            ..self
        }
    }

    pub fn is_public(&self) -> bool {
        matches!(self.authentication, ClientAuthentication::None)
    }

    pub fn oidc(&self) -> Option<&OidcSettings> {
        match &self.protocol {
            ClientProtocol::OpenIdConnect(settings) => Some(settings.as_ref()),
            ClientProtocol::Saml(_) => None,
        }
    }

    /// The keys content is encrypted for the client with: its encryption keys, else those of
    /// its authentication.
    pub fn encryption_keys(&self) -> Option<&JwksSource> {
        self.oidc()
            .and_then(|settings| settings.encryption.keys.as_ref())
            .or(match &self.authentication {
                ClientAuthentication::PrivateKeyJwt(source)
                | ClientAuthentication::SelfSignedTlsClientAuth(source) => Some(source),
                _ => None,
            })
    }

    pub fn saml(&self) -> Option<&SamlSettings> {
        match &self.protocol {
            ClientProtocol::Saml(settings) => Some(settings.as_ref()),
            ClientProtocol::OpenIdConnect(_) => None,
        }
    }

    /// The client's own `acr` mapping, else the realm's.
    pub fn acr_levels<'a>(&'a self, realm: &'a Realm) -> &'a AcrLevels {
        self.oidc()
            .map(|settings| &settings.acr_levels)
            .filter(|levels| !levels.is_empty())
            .unwrap_or(&realm.acr_levels)
    }

    /// The `acr` values asked for when a request names none.
    pub fn default_acr_values(&self) -> &[AcrValue] {
        self.oidc()
            .map_or(&[], |settings| settings.default_acr_values.as_slice())
    }

    pub fn scopes_bound_as(
        &self,
        binding: ScopeBinding,
    ) -> impl Iterator<Item = ClientScopeId> + '_ {
        self.client_scopes
            .iter()
            .filter(move |(_, b)| **b == binding)
            .map(|(id, _)| *id)
    }

    /// Checks invariants spanning several fields (e.g. public clients cannot use the client
    /// credentials grant).
    pub fn validate(&self) -> Result<(), ValidationError> {
        uris::navigable(ROOT_URL_FIELD, &self.root_url)?;
        match &self.protocol {
            ClientProtocol::OpenIdConnect(oidc) => oidc.validate(self.is_public()),
            ClientProtocol::Saml(saml) => saml.validate(self.is_public()),
        }
    }
}

impl_realm_scoped!(Client => Client);

impl MapperContainer for Client {
    fn protocol_mappers(&self) -> &ProtocolMappers {
        &self.protocol_mappers
    }

    fn with_protocol_mappers(self, protocol_mappers: ProtocolMappers) -> Self {
        Self {
            protocol_mappers,
            ..self
        }
    }
}

impl ScopeContainer for Client {
    fn scope_mappings(&self) -> &BTreeSet<RoleId> {
        &self.scope_mappings
    }

    fn with_scope_mappings(self, scope_mappings: BTreeSet<RoleId>) -> Self {
        Self {
            scope_mappings,
            ..self
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientProtocol {
    OpenIdConnect(Box<OidcSettings>),
    /// A SAML 2.0 service provider.
    Saml(Box<SamlSettings>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assurance::AuthenticationLevel;
    use crate::context::TenantContext;

    fn client() -> Client {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        Client::new(
            ClientId::generate(),
            realm,
            ClientIdentifier::parse("web").unwrap(),
        )
    }

    #[test]
    fn new_clients_are_locked_down() {
        let client = client();
        assert!(!client.full_scope_allowed);
        assert!(client.with_full_scope().full_scope_allowed);
        let oidc = OidcSettings::default();
        assert_eq!(
            oidc.grant_types,
            BTreeSet::from([GrantType::AuthorizationCode, GrantType::RefreshToken]),
            "no exchange, assertion, service account, device or backchannel grants"
        );
        assert_eq!(oidc.impersonation, ImpersonationExchange::Disabled);
        assert_eq!(
            oidc.exchanged_refresh_tokens,
            ExchangedRefreshTokens::Disabled
        );
        assert!(oidc.require_pkce);
        assert!(oidc.assertion_providers.is_empty());
        assert!(oidc.stored_token_providers.is_empty());
    }

    #[test]
    fn builders_compose() {
        let scope = ClientScopeId::generate();
        let client = client().with_scope(scope, ScopeBinding::Optional);
        assert_eq!(
            client
                .scopes_bound_as(ScopeBinding::Optional)
                .collect::<Vec<_>>(),
            [scope]
        );
        assert!(client.is_public());
    }

    #[test]
    fn clients_map_acr_values_or_use_the_realms_mapping() {
        let client = client();
        let gold = AcrValue::parse("gold").unwrap();
        let realm = Realm {
            acr_levels: [(gold.clone(), AuthenticationLevel::new(2))]
                .into_iter()
                .collect(),
            ..Realm::new(
                client.realm_id,
                TenantContext::new(client.tenant_id),
                "main".parse().unwrap(),
            )
        };
        assert_eq!(
            client.acr_levels(&realm).level_of(&gold),
            Some(AuthenticationLevel::new(2))
        );
        let own = client.clone().with_oidc(OidcSettings {
            acr_levels: [(gold.clone(), AuthenticationLevel::new(3))]
                .into_iter()
                .collect(),
            ..OidcSettings::default()
        });
        assert_eq!(
            own.acr_levels(&realm).level_of(&gold),
            Some(AuthenticationLevel::new(3))
        );
        assert_eq!(client.default_acr_values(), Vec::<AcrValue>::new());
    }

    #[test]
    fn public_clients_cannot_use_client_credentials() {
        for grant in [
            GrantType::ClientCredentials,
            GrantType::TokenExchange,
            GrantType::Ciba,
        ] {
            let settings = OidcSettings {
                grant_types: BTreeSet::from([grant]),
                ..OidcSettings::default()
            };
            assert!(
                client().with_oidc(settings).validate().is_err(),
                "{grant:?}"
            );
        }
        assert!(
            client().validate().is_err(),
            "authorization code without redirect URI"
        );
        let redirect = OidcSettings {
            redirect_uris: BTreeSet::from([Url::parse("https://app.example.com/cb").unwrap()]),
            ..OidcSettings::default()
        };
        assert!(client().with_oidc(redirect).validate().is_ok());
    }
}
