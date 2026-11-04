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
use kc_storage::TenantTransaction;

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

/// The identity provider mappers realms install themselves, found by name with the request's
/// transaction.
#[async_trait]
pub trait RealmIdpMappers: Send + Sync {
    /// The mapper `realm` runs as `name`; `None` when it installed none of that name, or a
    /// disabled one, or one that maps no identities.
    async fn mapper(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> BrokerResult<Option<Arc<dyn CustomIdpMapper>>>;
}

/// When mappers run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MapperPhase {
    /// A user is created from the identity: every mapper runs.
    Import,
    /// An existing user signs in: only mappers that synchronize ([`SyncMode::Force`]) run.
    Update,
}

/// Resolves mappings to their implementations: the built-in ones, registered custom ones, and
/// the mappers realms install, which never stand in for a registered one.
#[derive(Clone, Default)]
pub struct IdpMappers {
    custom: BTreeMap<ProviderId, Arc<dyn CustomIdpMapper>>,
    realms: Option<Arc<dyn RealmIdpMappers>>,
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
            ..self
        }
    }

    #[must_use]
    pub fn with_realms(self, realms: Arc<dyn RealmIdpMappers>) -> Self {
        Self {
            realms: Some(realms),
            ..self
        }
    }

    /// `user` changed by those of `mappers` that run in `phase`, in order. Custom mappings
    /// without an implementation are skipped; the realm's own are found with `tx`.
    pub async fn map<'a>(
        &self,
        tx: &dyn TenantTransaction,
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
        .try_fold(user, |user, mapper| self.apply(tx, mapper, user, identity))
        .await
    }

    async fn custom(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        provider: &ProviderId,
    ) -> BrokerResult<Option<Arc<dyn CustomIdpMapper>>> {
        match (self.custom.get(provider), &self.realms) {
            (Some(mapper), _) => Ok(Some(Arc::clone(mapper))),
            (None, Some(realms)) => realms.mapper(tx, realm, provider).await,
            (None, None) => Ok(None),
        }
    }

    async fn apply(
        &self,
        tx: &dyn TenantTransaction,
        mapper: &IdentityProviderMapper,
        user: MappedUser,
        identity: &BrokeredIdentity,
    ) -> BrokerResult<MappedUser> {
        match &mapper.mapping {
            IdpMapping::Custom(custom) => match self
                .custom(tx, mapper.realm_context(), &custom.provider)
                .await?
            {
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
            .field("realms", &self.realms.is_some())
            .finish()
    }
}
