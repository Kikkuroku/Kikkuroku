use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use kc_model::{
    Mapping, ProtocolMapper, ProviderId, RoleId, RoleName, SamlAttributeMapping, SamlValue,
    StringMap, TokenTarget,
};

use super::builtin::{
    AcrMapper, AddressMapper, AllowedWebOriginsMapper, AmrMapper, AudienceResolveMapper,
    AuthTimeMapper, FullNameMapper, SubjectMapper,
};
use super::mapped::MappedToken;
use super::subject::{SubjectData, TokenSubject};

/// Contributes claims to a token being built.
pub trait ClaimMapper {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken;

    /// What `map` reads of the subject that is loaded only on demand.
    fn needs(&self) -> BTreeSet<SubjectData> {
        BTreeSet::new()
    }
}

/// Adjusts the roles granted to a token before claims are built.
pub trait RoleMapper {
    fn map_roles(&self, grant: RoleGrant) -> RoleGrant;
}

/// A claim mapper provided outside this crate, configured per mapper instance.
pub trait CustomMapper: Send + Sync {
    fn map(&self, config: &StringMap, token: MappedToken, subject: &TokenSubject) -> MappedToken;

    /// What `map` reads of the subject that is loaded only on demand; without it, those parts
    /// of the subject are empty.
    fn needs(&self, _config: &StringMap) -> BTreeSet<SubjectData> {
        BTreeSet::new()
    }
}

/// Roles granted to a token and the names they appear under.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleGrant {
    pub roles: BTreeSet<RoleId>,
    pub renamed: BTreeMap<RoleId, RoleName>,
}

impl RoleGrant {
    pub fn new(roles: BTreeSet<RoleId>) -> Self {
        Self {
            roles,
            renamed: BTreeMap::new(),
        }
    }
}

/// Resolves mappings to their implementations: built-in ones and registered custom mappers.
#[derive(Clone, Default)]
pub struct MapperRegistry {
    custom: BTreeMap<ProviderId, Arc<dyn CustomMapper>>,
}

impl MapperRegistry {
    #[must_use]
    pub fn with_custom(self, provider: ProviderId, mapper: Arc<dyn CustomMapper>) -> Self {
        Self {
            custom: self
                .custom
                .into_iter()
                .chain([(provider, mapper)])
                .collect(),
        }
    }

    pub fn map_roles<'a>(
        &self,
        mappers: impl IntoIterator<Item = &'a ProtocolMapper>,
        grant: RoleGrant,
    ) -> RoleGrant {
        mappers
            .into_iter()
            .filter_map(|mapper| role_mapper(&mapper.mapping))
            .fold(grant, |grant, mapper| mapper.map_roles(grant))
    }

    /// What `mappers` read of the subject that is loaded only on demand.
    pub fn needs<'a>(
        &self,
        mappers: impl IntoIterator<Item = &'a ProtocolMapper>,
    ) -> BTreeSet<SubjectData> {
        mappers
            .into_iter()
            .flat_map(|mapper| match &mapper.mapping {
                Mapping::Custom(custom) => self
                    .custom
                    .get(&custom.provider)
                    .map(|implementation| implementation.needs(&custom.config))
                    .unwrap_or_default(),
                Mapping::SamlAttribute(saml) => saml_needs(saml),
                mapping => claim_mapper(mapping)
                    .map(ClaimMapper::needs)
                    .unwrap_or_default(),
            })
            .collect()
    }

    pub fn map_claims<'a>(
        &self,
        mappers: impl IntoIterator<Item = &'a ProtocolMapper>,
        target: TokenTarget,
        subject: &TokenSubject,
    ) -> MappedToken {
        mappers
            .into_iter()
            .filter(|mapper| mapper.applies_to(target))
            .fold(MappedToken::default(), |token, mapper| {
                match &mapper.mapping {
                    Mapping::Custom(custom) => match self.custom.get(&custom.provider) {
                        Some(implementation) => implementation.map(&custom.config, token, subject),
                        None => token,
                    },
                    mapping => match claim_mapper(mapping) {
                        Some(implementation) => implementation.map(token, subject),
                        None => token,
                    },
                }
            })
    }
}

fn claim_mapper(mapping: &Mapping) -> Option<&dyn ClaimMapper> {
    match mapping {
        Mapping::Subject => Some(&SubjectMapper),
        Mapping::AuthTime => Some(&AuthTimeMapper),
        Mapping::FullName => Some(&FullNameMapper),
        Mapping::Address => Some(&AddressMapper),
        Mapping::AudienceResolve => Some(&AudienceResolveMapper),
        Mapping::AllowedWebOrigins => Some(&AllowedWebOriginsMapper),
        Mapping::Acr => Some(&AcrMapper),
        Mapping::Amr => Some(&AmrMapper),
        Mapping::User(mapper) => Some(mapper),
        Mapping::SessionNote(mapper) => Some(mapper),
        Mapping::Hardcoded(mapper) => Some(mapper),
        Mapping::RealmRoles(mapper) => Some(mapper),
        Mapping::ClientRoles(mapper) => Some(mapper),
        Mapping::Groups(mapper) => Some(mapper),
        Mapping::Audience(mapper) => Some(mapper),
        Mapping::Organizations(mapper) => Some(mapper),
        Mapping::HardcodedRole(_)
        | Mapping::RoleRename(_)
        | Mapping::Custom(_)
        | Mapping::SamlAttribute(_) => None,
    }
}

/// What a SAML attribute reads of the subject that is loaded only on demand.
fn saml_needs(mapping: &SamlAttributeMapping) -> BTreeSet<SubjectData> {
    match mapping.value {
        SamlValue::Groups { .. } => BTreeSet::from([SubjectData::Groups]),
        SamlValue::Organizations => BTreeSet::from([SubjectData::Organizations]),
        SamlValue::User { .. }
        | SamlValue::Roles
        | SamlValue::Hardcoded { .. }
        | SamlValue::SessionNote { .. } => BTreeSet::new(),
    }
}

fn role_mapper(mapping: &Mapping) -> Option<&dyn RoleMapper> {
    match mapping {
        Mapping::HardcodedRole(mapper) => Some(mapper),
        Mapping::RoleRename(mapper) => Some(mapper),
        _ => None,
    }
}

impl fmt::Debug for MapperRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MapperRegistry")
            .field("custom", &self.custom.keys().collect::<Vec<_>>())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{
        ClaimPath, CustomMapping, GroupsClaim, OrganizationDetail, OrganizationFormat,
        OrganizationsClaim,
    };

    use super::*;

    const GROUPS: &str = "groups";
    const ORGANIZATION: &str = "organization";
    const TEAMS: &str = "teams";
    const UNKNOWN: &str = "unknown";

    /// Reads the user's realm groups.
    struct Teams;

    impl CustomMapper for Teams {
        fn map(&self, _: &StringMap, token: MappedToken, _: &TokenSubject) -> MappedToken {
            token
        }

        fn needs(&self, _: &StringMap) -> BTreeSet<SubjectData> {
            BTreeSet::from([SubjectData::Groups])
        }
    }

    fn mapper(mapping: Mapping) -> ProtocolMapper {
        ProtocolMapper::new(mapping, [TokenTarget::AccessToken])
    }

    fn custom(provider: &str) -> ProtocolMapper {
        mapper(Mapping::Custom(CustomMapping {
            provider: provider.parse().unwrap(),
            config: StringMap::new(),
        }))
    }

    fn claim(path: &str) -> ClaimPath {
        path.parse().unwrap()
    }

    #[test]
    fn the_subject_holds_what_built_in_and_custom_mappers_read() {
        let registry =
            MapperRegistry::default().with_custom(TEAMS.parse().unwrap(), Arc::new(Teams));
        let groups = mapper(Mapping::Groups(GroupsClaim {
            claim: claim(GROUPS),
            full_path: true,
        }));
        let organizations = |format| {
            mapper(Mapping::Organizations(OrganizationsClaim {
                claim: claim(ORGANIZATION),
                format,
            }))
        };
        let aliases = organizations(OrganizationFormat::Aliases);
        let with_groups = organizations(OrganizationFormat::Detailed {
            details: BTreeSet::from([OrganizationDetail::Groups]),
        });

        assert_eq!(
            registry.needs([&groups]),
            BTreeSet::from([SubjectData::Groups])
        );
        assert_eq!(
            registry.needs([&aliases]),
            BTreeSet::from([SubjectData::Organizations])
        );
        assert_eq!(
            registry.needs([&with_groups]),
            BTreeSet::from([SubjectData::Organizations, SubjectData::OrganizationGroups])
        );
        assert_eq!(
            registry.needs([&custom(TEAMS)]),
            BTreeSet::from([SubjectData::Groups])
        );
        assert_eq!(registry.needs([&custom(UNKNOWN)]), BTreeSet::new());
        assert_eq!(registry.needs([&mapper(Mapping::Subject)]), BTreeSet::new());
    }

    #[test]
    fn saml_attributes_read_the_subject_but_add_no_claims() {
        use kc_model::{SamlAttribute, SamlAttributeMapping, SamlValue};

        let registry = MapperRegistry::default();
        let saml = |value| {
            ProtocolMapper::new(
                Mapping::SamlAttribute(SamlAttributeMapping {
                    value,
                    attribute: SamlAttribute {
                        name: GROUPS.to_owned(),
                        friendly_name: None,
                        name_format: kc_model::AttributeNameFormat::Basic,
                        values: kc_model::AttributeValues::OneAttribute,
                    },
                }),
                [TokenTarget::SamlAssertion],
            )
        };
        let groups = saml(SamlValue::Groups { full_path: false });
        let organizations = saml(SamlValue::Organizations);
        let roles = saml(SamlValue::Roles);
        assert_eq!(
            registry.needs([&groups, &organizations, &roles]),
            BTreeSet::from([SubjectData::Groups, SubjectData::Organizations])
        );
        assert!(
            Mapping::Groups(GroupsClaim {
                claim: claim(GROUPS),
                full_path: false,
            })
            .fits(TokenTarget::AccessToken)
        );
        assert!(!groups.mapping.fits(TokenTarget::AccessToken));
        assert!(groups.mapping.fits(TokenTarget::SamlAssertion));
        assert!(
            !Mapping::Groups(GroupsClaim {
                claim: claim(GROUPS),
                full_path: false,
            })
            .fits(TokenTarget::SamlAssertion)
        );
    }
}
