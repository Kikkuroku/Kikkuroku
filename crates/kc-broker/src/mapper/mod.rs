mod admin;
mod builtin;
mod mapped;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{
    IdentityProvider, IdentityProviderMapper, IdpHardcodedSessionNote, IdpMapping, ProviderId,
    RealmContext, RealmScoped, StringMap, SyncMode,
};

pub(crate) use self::admin::without_admin_roles;
pub use self::mapped::MappedUser;
use crate::error::BrokerResult;
use crate::identity::BrokeredIdentity;

/// Changes what a brokered user's account gets.
pub trait IdpMapper {
    fn map(&self, user: MappedUser, identity: &BrokeredIdentity) -> MappedUser;
}

/// A mapper provided outside this crate, configured per mapper instance; it may look things
/// up elsewhere, and its errors fail the login.
#[async_trait]
pub trait CustomIdpMapper: Send + Sync {
    /// `user` changed by the mapper of `realm` configured with `config`.
    async fn map(
        &self,
        realm: RealmContext,
        config: &StringMap,
        user: MappedUser,
        identity: &BrokeredIdentity,
    ) -> BrokerResult<MappedUser>;
}

/// When mappers run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MapperPhase {
    /// A user is created from the identity: every mapper runs.
    Import,
    /// An existing user signs in: only mappers that synchronize ([`SyncMode::Force`]) run.
    Update,
}

/// Resolves mappings to their implementations: the built-in ones and registered custom ones.
#[derive(Clone, Default)]
pub struct IdpMappers {
    custom: BTreeMap<ProviderId, Arc<dyn CustomIdpMapper>>,
}

impl IdpMappers {
    #[must_use]
    pub fn with_custom(self, provider: ProviderId, mapper: Arc<dyn CustomIdpMapper>) -> Self {
        Self {
            custom: self
                .custom
                .into_iter()
                .chain([(provider, mapper)])
                .collect(),
        }
    }

    /// `user` changed by those of `mappers` that run in `phase`, in order. Custom mappings
    /// without a registered implementation are skipped.
    pub async fn map<'a>(
        &self,
        provider: &IdentityProvider,
        mappers: impl IntoIterator<Item = &'a IdentityProviderMapper>,
        phase: MapperPhase,
        user: MappedUser,
        identity: &BrokeredIdentity,
    ) -> BrokerResult<MappedUser> {
        stream::iter(
            mappers
                .into_iter()
                .filter(|mapper| runs_in(provider, mapper, phase)),
        )
        .map(Ok)
        .try_fold(user, |user, mapper| self.apply(mapper, user, identity))
        .await
    }

    async fn apply(
        &self,
        mapper: &IdentityProviderMapper,
        user: MappedUser,
        identity: &BrokeredIdentity,
    ) -> BrokerResult<MappedUser> {
        match &mapper.mapping {
            IdpMapping::Custom(custom) => match self.custom.get(&custom.provider) {
                Some(implementation) => {
                    implementation
                        .map(mapper.realm_context(), &custom.config, user, identity)
                        .await
                }
                None => Ok(user),
            },
            mapping => Ok(match builtin(mapping) {
                Some(implementation) => implementation.map(user, identity),
                None => user,
            }),
        }
    }
}

/// The user session notes `mappers` set; they apply on every login.
pub fn session_notes<'a>(
    mappers: impl IntoIterator<Item = &'a IdentityProviderMapper>,
) -> StringMap {
    mappers
        .into_iter()
        .filter_map(|mapper| match &mapper.mapping {
            IdpMapping::HardcodedSessionNote(IdpHardcodedSessionNote { note, value }) => {
                Some((note.clone(), value.clone()))
            }
            _ => None,
        })
        .collect()
}

fn runs_in(
    provider: &IdentityProvider,
    mapper: &IdentityProviderMapper,
    phase: MapperPhase,
) -> bool {
    match phase {
        MapperPhase::Import => true,
        MapperPhase::Update => mapper.sync_mode.unwrap_or(provider.sync_mode) == SyncMode::Force,
    }
}

fn builtin(mapping: &IdpMapping) -> Option<&dyn IdpMapper> {
    match mapping {
        IdpMapping::HardcodedRole(mapper) => Some(mapper),
        IdpMapping::HardcodedAttribute(mapper) => Some(mapper),
        IdpMapping::ClaimToAttribute(mapper) => Some(mapper),
        IdpMapping::ClaimToRole(mapper) => Some(mapper),
        IdpMapping::HardcodedGroup(mapper) => Some(mapper),
        IdpMapping::ClaimsToGroup(mapper) => Some(mapper),
        IdpMapping::UsernameTemplate(mapper) => Some(mapper),
        IdpMapping::HardcodedSessionNote(_) | IdpMapping::Custom(_) => None,
    }
}

impl fmt::Debug for IdpMappers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdpMappers")
            .field("custom", &self.custom.keys().collect::<Vec<_>>())
            .finish()
    }
}
