mod authentication;
mod oidc;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use url::Url;

pub use self::authentication::{ClientAuthentication, ClientSecret, JwksSource, StoredSecret};
pub use self::oidc::{
    AccessTokenFormat, BackchannelLogout, GrantType, HeadlessLogin, OidcSettings, WebOrigins,
};
use crate::Timestamp;
use crate::client_scope::ScopeBinding;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::error::ValidationError;
use crate::ids::{AuthenticationFlowId, ClientId, ClientScopeId, RealmId, RoleId, TenantId};
use crate::names::ClientIdentifier;
use crate::protocol_mapper::{ProtocolMapper, ProtocolMappers};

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
}

impl Client {
    /// An enabled, public OpenID Connect client using the authorization code flow.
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
            protocol: ClientProtocol::OpenIdConnect(OidcSettings::default()),
            root_url: None,
            home_url: None,
            consent_required: false,
            full_scope_allowed: true,
            client_scopes: BTreeMap::new(),
            scope_mappings: BTreeSet::new(),
            protocol_mappers: ProtocolMappers::new(),
            browser_flow: None,
            revoked_before: None,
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
            protocol: ClientProtocol::OpenIdConnect(settings),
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

    #[must_use]
    pub fn with_mapper(self, name: impl Into<String>, mapper: ProtocolMapper) -> Self {
        let protocol_mappers = self
            .protocol_mappers
            .into_iter()
            .chain([(name.into(), mapper)])
            .collect();
        Self {
            protocol_mappers,
            ..self
        }
    }

    pub fn is_public(&self) -> bool {
        matches!(self.authentication, ClientAuthentication::None)
    }

    pub fn oidc(&self) -> Option<&OidcSettings> {
        match &self.protocol {
            ClientProtocol::OpenIdConnect(settings) => Some(settings),
        }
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
        self.oidc()
            .map_or(Ok(()), |oidc| oidc.validate(self.is_public()))
    }
}

impl_realm_scoped!(Client => Client);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientProtocol {
    OpenIdConnect(OidcSettings),
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn public_clients_cannot_use_client_credentials() {
        let settings = OidcSettings {
            grant_types: BTreeSet::from([GrantType::ClientCredentials]),
            ..OidcSettings::default()
        };
        assert!(client().with_oidc(settings).validate().is_err());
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
