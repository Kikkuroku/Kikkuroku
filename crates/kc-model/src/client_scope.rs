use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{ClientScopeId, RealmId, RoleId, TenantId};
use crate::names::ScopeName;
use crate::protocol_mapper::{MapperContainer, ProtocolMappers, ScopeContainer};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeBinding {
    /// Always applied.
    Default,
    /// Applied when requested in the `scope` parameter.
    Optional,
}

/// What a scope's argument names when it is requested as `name:argument`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeParameter {
    /// The scope takes no argument.
    #[default]
    None,
    /// An organization by alias, or `*` for every organization of the user.
    Organization,
    /// A user, by username, who may act for the signed-in user through token exchange.
    UserDelegation,
    /// A client, by client id, whose service account may act for the signed-in user through
    /// token exchange.
    ClientDelegation,
}

impl ScopeParameter {
    /// Whether the scope lets someone act for the user; such scopes are consented to at every
    /// login and take exactly one argument.
    pub const fn delegates(self) -> bool {
        matches!(self, Self::UserDelegation | Self::ClientDelegation)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientScope {
    pub id: ClientScopeId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub name: ScopeName,
    pub description: Option<String>,
    pub consent_screen: ConsentScreen,
    pub include_in_token_scope: bool,
    pub protocol_mappers: ProtocolMappers,
    /// Roles this scope lets into tokens of clients without full scope.
    pub scope_mappings: BTreeSet<RoleId>,
    pub parameter: ScopeParameter,
}

impl ClientScope {
    #[must_use]
    pub fn new(id: ClientScopeId, realm: RealmContext, name: ScopeName) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            name,
            description: None,
            consent_screen: ConsentScreen::default(),
            include_in_token_scope: true,
            protocol_mappers: ProtocolMappers::new(),
            scope_mappings: BTreeSet::new(),
            parameter: ScopeParameter::None,
        }
    }

    #[must_use]
    pub fn with_parameter(self, parameter: ScopeParameter) -> Self {
        Self { parameter, ..self }
    }

    #[must_use]
    pub fn with_consent_screen(self, consent_screen: ConsentScreen) -> Self {
        Self {
            consent_screen,
            ..self
        }
    }
}

impl_realm_scoped!(ClientScope => ClientScope);

impl MapperContainer for ClientScope {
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

impl ScopeContainer for ClientScope {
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentScreen {
    Hidden,
    #[default]
    Shown,
    ShownAs(String),
}
