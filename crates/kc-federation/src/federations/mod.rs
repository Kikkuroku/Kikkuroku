mod access;
mod adoption;
mod grants;
mod lookup;
mod profile;
mod recheck;
mod status;
mod writes;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use kc_model::vocabulary::component;
use kc_model::{Component, ProviderId, Realm};
use kc_storage::{ComponentParent, ComponentQuery, TenantTransaction};

use crate::error::{FederationError, FederationErrorKind, FederationResult};
use crate::provider::{FederationProvider, ProviderSettings, UserFederation};

pub use self::adoption::Adoption;
pub(crate) use self::lookup::imported;
pub use self::status::DirectoryStatus;

/// What the realm may not change of a federated user itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Locked {
    /// User profile attributes, by name.
    pub attributes: BTreeSet<String>,
    pub password: PasswordHandling,
}

/// Where a user's new password goes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum PasswordHandling {
    /// The realm keeps it: local users, and those of unsynced or deleted providers.
    #[default]
    Realm,
    /// The user's provider takes it ([`Federations::write_password`]).
    Provider,
    /// Nowhere: the user's provider is read-only.
    Locked,
}

/// The kinds of federation provider the server knows, by provider id, and what a realm does
/// with their users: looking them up, importing them, refreshing their imported copies and
/// checking their passwords.
#[derive(Clone, Default)]
pub struct Federations {
    kinds: BTreeMap<String, Arc<dyn UserFederation>>,
}

/// A provider of the realm with its mappers and settings.
pub(crate) struct Configured {
    pub(crate) component: Component,
    mappers: Vec<Component>,
    settings: ProviderSettings,
}

impl Configured {
    pub(crate) fn provider(&self) -> FederationProvider<'_> {
        FederationProvider {
            component: &self.component,
            mappers: &self.mappers,
        }
    }
}

impl fmt::Debug for Federations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Federations")
            .field("kinds", &self.kinds.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// `component` with its mappers.
pub(crate) async fn configured(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    component: Component,
    settings: ProviderSettings,
) -> FederationResult<Configured> {
    let mappers = tx
        .components()
        .list(
            realm.context(),
            &ComponentQuery {
                parent: ComponentParent::Component(component.id),
                ..ComponentQuery::default()
            },
        )
        .await?;
    Ok(Configured {
        component,
        mappers,
        settings,
    })
}

impl Federations {
    /// `self` reaching the providers of the kind `provider` through `kind`.
    #[must_use]
    pub fn with(self, provider: impl Into<String>, kind: Arc<dyn UserFederation>) -> Self {
        Self {
            kinds: self
                .kinds
                .into_iter()
                .chain([(provider.into(), kind)])
                .collect(),
        }
    }

    /// The provider ids of the kinds.
    pub fn kinds(&self) -> impl Iterator<Item = &str> {
        self.kinds.keys().map(String::as_str)
    }

    pub(super) fn kind(&self, component: &Component) -> Option<&dyn UserFederation> {
        self.kinds.get(component.provider()).map(AsRef::as_ref)
    }

    /// The settings of the provider `component` configures, when its kind is installed.
    pub fn settings(&self, component: &Component) -> Option<ProviderSettings> {
        self.known(component).map(|(_, settings)| settings)
    }

    /// The kind and settings of the provider `component` configures, when the kind is
    /// installed and knows the settings.
    pub(crate) fn known(
        &self,
        component: &Component,
    ) -> Option<(&dyn UserFederation, ProviderSettings)> {
        self.kind(component)
            .and_then(|kind| kind.settings(component).map(|settings| (kind, settings)))
    }

    pub(super) fn installed(&self, component: &Component) -> FederationResult<&dyn UserFederation> {
        self.kind(component).ok_or_else(|| {
            FederationError::new(
                FederationErrorKind::Misconfigured,
                format!("no {} user federation is installed", component.provider()),
            )
        })
    }

    /// The kind of `component`, to keep past the call.
    pub(super) fn shared(
        &self,
        component: &Component,
    ) -> FederationResult<Arc<dyn UserFederation>> {
        self.kinds
            .get(component.provider())
            .cloned()
            .ok_or_else(|| {
                FederationError::new(
                    FederationErrorKind::Misconfigured,
                    format!("no {} user federation is installed", component.provider()),
                )
            })
    }

    /// The realm's enabled providers of known kinds, in ascending priority.
    pub(super) async fn providers(
        &self,
        tx: &dyn TenantTransaction,
        realm: &Realm,
    ) -> FederationResult<Vec<Configured>> {
        let provider_type = ProviderId::parse(component::USER_FEDERATION)
            .map_err(|err| FederationError::new(FederationErrorKind::Misconfigured, err))?;
        let query = ComponentQuery {
            provider_type: Some(provider_type),
            ..ComponentQuery::default()
        };
        let mut enabled: Vec<(Component, ProviderSettings)> = tx
            .components()
            .list(realm.context(), &query)
            .await?
            .into_iter()
            .filter_map(|component| {
                self.known(&component)
                    .map(|(_, settings)| (component, settings))
            })
            .filter(|(_, settings)| settings.enabled)
            .collect();
        enabled.sort_by_key(|(_, settings)| settings.priority);
        let mut providers = Vec::with_capacity(enabled.len());
        for (component, settings) in enabled {
            providers.push(configured(tx, realm, component, settings).await?);
        }
        Ok(providers)
    }
}
