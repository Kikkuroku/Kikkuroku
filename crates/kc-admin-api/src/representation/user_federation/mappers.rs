use kc_model::validation::{FieldPath, Refused, Validated, validated};
use kc_model::vocabulary::component;
use kc_model::{
    AttributeName, Attributes, Component, ComponentConfig, ComponentId, CustomComponent, GroupId,
    Invalid, LdapAttribute, MembershipEdits, ProviderId, RealmContext, RoleId, Selection,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::vocabulary::federation as member;

use super::mapping::built_in;
use super::membership::{
    MembershipSourceRepresentation, MembershipTargetRepresentation, NameRuleRepresentation,
};

/// What an LDAP provider reads into its users.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LdapMapperRepresentation {
    /// Read-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<ComponentId>,
    pub name: String,
    pub mapper: LdapMappingRepresentation,
}

/// A role or group a mapper names, with the place naming it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapperReference {
    Role(FieldPath, RoleId),
    Group(FieldPath, GroupId),
}

/// What a mapper does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum LdapMappingRepresentation {
    /// The user attribute `attribute` takes the values of `ldap_attribute`.
    Attribute {
        attribute: AttributeName,
        ldap_attribute: LdapAttribute,
    },
    /// First and last name split from `ldap_attribute` at its last space.
    FullName { ldap_attribute: LdapAttribute },
    /// The user attribute `attribute` is `value` for every user.
    HardcodedAttribute {
        attribute: AttributeName,
        value: String,
    },
    /// Every user has `role`.
    HardcodedRole { role: RoleId },
    /// Every user is a member of `group`.
    HardcodedGroup { group: GroupId },
    /// The users' entries hold `value` in `ldapAttribute`, written to new entries and to those
    /// holding none.
    HardcodedLdapAttribute {
        ldap_attribute: LdapAttribute,
        value: String,
    },
    /// Roles, groups or attribute values translated from the names of the user's groups.
    Membership {
        /// Where the names of the user's groups come from.
        source: MembershipSourceRepresentation,
        /// Tried in order; a name takes the translation of the first rule matching it.
        rules: Vec<NameRuleRepresentation>,
        target: MembershipTargetRepresentation,
        #[serde(default)]
        selection: Selection,
        /// Where the realm's changes to the translated roles or groups go.
        #[serde(default)]
        edits: MembershipEdits,
    },
    /// Active Directory's account controls disable users whose account is disabled there.
    AccountControl,
    /// A mapper of the kind an extension registered as `provider`.
    Custom {
        provider: ProviderId,
        #[serde(default)]
        config: Attributes,
    },
}

impl LdapMapperRepresentation {
    /// The representation of `component`; none for components that are no LDAP mapper.
    pub fn of(component: &Component) -> Option<Self> {
        let mapper = match &component.config {
            ComponentConfig::LdapMapper(mapper) => LdapMappingRepresentation::from(mapper.clone()),
            ComponentConfig::Custom(custom)
                if custom.provider_type.as_str() == component::LDAP_MAPPER =>
            {
                LdapMappingRepresentation::Custom {
                    provider: custom.provider.clone(),
                    config: custom.config.clone(),
                }
            }
            _ => return None,
        };
        Some(Self {
            id: Some(component.id),
            name: component.name.clone(),
            mapper,
        })
    }

    /// The component of the mapper `id` below `provider`.
    pub fn component(
        &self,
        id: ComponentId,
        realm: RealmContext,
        provider: ComponentId,
    ) -> Validated<Component> {
        let named = (!self.name.trim().is_empty())
            .then_some(())
            .ok_or_else(|| Refused::new(FieldPath::member(member::NAME), Invalid::Required));
        let config = self.config();
        let refusals: Vec<Refused> = [named.err(), config.clone().err()]
            .into_iter()
            .flatten()
            .collect();
        validated((), refusals)?;
        let config = config.map_err(|err| vec![err])?;
        Ok(Component::new(id, realm, self.name.trim(), config).child_of(provider))
    }

    fn config(&self) -> Result<ComponentConfig, Refused> {
        let at = FieldPath::member(member::MAPPER);
        match built_in(self.mapper.clone()) {
            Ok(mapper) => mapper
                .validate()
                .map(|()| mapper.into())
                .map_err(|err| Refused::new(at, err)),
            Err((provider, config)) => {
                let provider_type = ProviderId::parse(component::LDAP_MAPPER)
                    .map_err(|err| Refused::new(at, err))?;
                Ok(CustomComponent {
                    config,
                    ..CustomComponent::new(provider_type, provider)
                }
                .into())
            }
        }
    }

    /// The role or group the mapper names, at its place.
    pub fn reference(&self) -> Option<MapperReference> {
        let at = FieldPath::member(member::MAPPER);
        match &self.mapper {
            LdapMappingRepresentation::HardcodedRole { role } => {
                Some(MapperReference::Role(at.at(member::ROLE), *role))
            }
            LdapMappingRepresentation::HardcodedGroup { group } => {
                Some(MapperReference::Group(at.at(member::GROUP), *group))
            }
            _ => None,
        }
    }
}
