use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::context::{RealmContext, impl_realm_scoped};
use crate::ids::{ClientScopeId, RealmId, RoleId, TenantId};
use crate::names::ScopeName;
use crate::protocol_mapper::{ProtocolMapper, ProtocolMappers};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeBinding {
    /// Always applied.
    Default,
    /// Applied when requested in the `scope` parameter.
    Optional,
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

    #[must_use]
    pub fn with_consent_screen(self, consent_screen: ConsentScreen) -> Self {
        Self {
            consent_screen,
            ..self
        }
    }
}

impl_realm_scoped!(ClientScope => ClientScope);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentScreen {
    Hidden,
    #[default]
    Shown,
    ShownAs(String),
}
