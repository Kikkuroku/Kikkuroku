use serde::{Deserialize, Serialize};

use crate::Attributes;
use crate::context::{RealmContext, impl_realm_scoped};
use crate::federation::{LdapFederation, LdapMapper};
use crate::ids::{ComponentId, RealmId, TenantId};
use crate::names::ProviderId;
use crate::vocabulary::component;

/// A configurable part of a realm: a built-in one with typed settings, or an extension's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    pub id: ComponentId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub parent_id: Option<ComponentId>,
    pub name: String,
    pub config: ComponentConfig,
}

impl Component {
    #[must_use]
    pub fn new(
        id: ComponentId,
        realm: RealmContext,
        name: impl Into<String>,
        config: impl Into<ComponentConfig>,
    ) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            parent_id: None,
            name: name.into(),
            config: config.into(),
        }
    }

    #[must_use]
    pub fn child_of(self, parent: ComponentId) -> Self {
        Self {
            parent_id: Some(parent),
            ..self
        }
    }

    /// What kind of component this is, which listings filter by.
    pub fn provider_type(&self) -> &str {
        self.config.provider_type()
    }

    /// The provider of that kind the component is for.
    pub fn provider(&self) -> &str {
        self.config.provider()
    }
}

impl_realm_scoped!(Component => Component);

/// What a component is, with its settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ComponentConfig {
    /// A user federation provider reading users from an LDAP directory.
    LdapFederation(Box<LdapFederation>),
    /// What an LDAP provider reads into its users; below that provider.
    LdapMapper(LdapMapper),
    /// A component an extension provides; its settings are the provider's to read.
    Custom(CustomComponent),
}

impl ComponentConfig {
    pub fn provider_type(&self) -> &str {
        match self {
            Self::LdapFederation(_) => component::USER_FEDERATION,
            Self::LdapMapper(_) => component::LDAP_MAPPER,
            Self::Custom(custom) => custom.provider_type.as_str(),
        }
    }

    pub fn provider(&self) -> &str {
        match self {
            Self::LdapFederation(_) => component::LDAP,
            Self::LdapMapper(mapper) => mapper.provider(),
            Self::Custom(custom) => custom.provider.as_str(),
        }
    }

    pub fn ldap_federation(&self) -> Option<&LdapFederation> {
        match self {
            Self::LdapFederation(federation) => Some(federation),
            _ => None,
        }
    }

    pub fn ldap_mapper(&self) -> Option<&LdapMapper> {
        match self {
            Self::LdapMapper(mapper) => Some(mapper),
            _ => None,
        }
    }
}

impl From<LdapMapper> for ComponentConfig {
    fn from(mapper: LdapMapper) -> Self {
        Self::LdapMapper(mapper)
    }
}

impl From<LdapFederation> for ComponentConfig {
    fn from(federation: LdapFederation) -> Self {
        Self::LdapFederation(Box::new(federation))
    }
}

impl From<CustomComponent> for ComponentConfig {
    fn from(custom: CustomComponent) -> Self {
        Self::Custom(custom)
    }
}

/// A component of an extension's `provider` of `provider_type`, with settings as a map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomComponent {
    pub provider_type: ProviderId,
    pub provider: ProviderId,
    #[serde(default)]
    pub config: Attributes,
}

impl CustomComponent {
    #[must_use]
    pub fn new(provider_type: ProviderId, provider: ProviderId) -> Self {
        Self {
            provider_type,
            provider,
            config: Attributes::new(),
        }
    }

    pub fn config_value(&self, key: &str) -> Option<&str> {
        self.config.get(key)?.first().map(String::as_str)
    }
}
