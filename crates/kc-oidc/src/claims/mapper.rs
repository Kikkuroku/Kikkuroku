use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use kc_model::{Mapping, ProtocolMapper, ProviderId, RoleId, RoleName, StringMap, TokenTarget};

use super::builtin::{
    AcrMapper, AddressMapper, AllowedWebOriginsMapper, AmrMapper, AudienceResolveMapper,
    AuthTimeMapper, FullNameMapper, SubjectMapper,
};
use super::mapped::MappedToken;
use super::subject::TokenSubject;

/// Contributes claims to a token being built.
pub trait ClaimMapper {
    fn map(&self, token: MappedToken, subject: &TokenSubject) -> MappedToken;
}

/// Adjusts the roles granted to a token before claims are built.
pub trait RoleMapper {
    fn map_roles(&self, grant: RoleGrant) -> RoleGrant;
}

/// A claim mapper provided outside this crate, configured per mapper instance.
pub trait CustomMapper: Send + Sync {
    fn map(&self, config: &StringMap, token: MappedToken, subject: &TokenSubject) -> MappedToken;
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
        Mapping::HardcodedRole(_) | Mapping::RoleRename(_) | Mapping::Custom(_) => None,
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
