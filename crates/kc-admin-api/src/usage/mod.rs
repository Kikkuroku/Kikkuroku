mod actions;
mod steps;

pub(crate) use self::actions::usage;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::validation::{FieldPath, Refusals, Refused, validated};
use kc_model::{Invalid, ProviderId, RealmContext, StringMap};
use kc_storage::TenantTransaction;

use crate::components::{InspectedComponent, RealmComponents};
use crate::error::AdminError;
use crate::request::AdminRequest;
use crate::vocabulary::field;

/// A provider named for one use with its settings, at `at` in the request.
#[derive(Debug)]
pub struct ComponentUse<'a> {
    point: &'static str,
    provider: &'a ProviderId,
    config: &'a StringMap,
    at: FieldPath,
    provider_member: &'static str,
}

impl<'a> ComponentUse<'a> {
    pub(crate) fn new(
        point: &'static str,
        provider: &'a ProviderId,
        config: &'a StringMap,
        at: FieldPath,
    ) -> Self {
        Self {
            point,
            provider,
            config,
            at,
            provider_member: field::PROVIDER,
        }
    }

    /// The use with its place below `parent`.
    pub(crate) fn within(self, parent: &FieldPath) -> Self {
        Self {
            at: self.at.within(parent),
            ..self
        }
    }

    pub(crate) fn with_provider_member(self, provider_member: &'static str) -> Self {
        Self {
            provider_member,
            ..self
        }
    }
}

fn malformed(at: FieldPath, reason: &str) -> Refused {
    Refused::new(
        at,
        Invalid::Malformed {
            reason: reason.to_owned(),
        },
    )
}

/// A realm's installations as a transaction holds them, and the runtime that compiles their
/// components.
#[derive(Clone, Copy)]
pub(crate) struct RealmInstallations<'a> {
    pub(crate) tx: &'a dyn TenantTransaction,
    pub(crate) realm: RealmContext,
    pub(crate) components: &'a dyn RealmComponents,
}

impl RealmInstallations<'_> {
    /// Refuses the uses naming one of the installations whose component does not implement the
    /// use's extension point or whose usage schema refuses its settings; providers the server
    /// provides and unknown ones pass. Each provider is looked up and compiled once.
    pub(crate) async fn refusals(
        self,
        uses: impl IntoIterator<Item = ComponentUse<'_>>,
    ) -> Result<Refusals, AdminError> {
        let uses: Vec<ComponentUse<'_>> = uses.into_iter().collect();
        let names: BTreeSet<&ProviderId> = uses
            .iter()
            .map(|component_use| component_use.provider)
            .collect();
        let providers: BTreeMap<&ProviderId, Provider> = stream::iter(names)
            .then(|name| async move { Ok::<_, AdminError>((name, self.provider(name).await?)) })
            .try_collect()
            .await?;
        Ok(uses
            .iter()
            .filter_map(|component_use| {
                providers
                    .get(component_use.provider)
                    .and_then(|provider| provider.refusal(component_use))
            })
            .collect())
    }

    /// The component of the realm's installation `name` when it runs and implements `point`.
    pub(crate) async fn implementing(
        self,
        name: &ProviderId,
        point: &str,
    ) -> Result<Option<Arc<dyn InspectedComponent>>, AdminError> {
        Ok(match self.provider(name).await? {
            Provider::Component { points, component } if points.iter().any(|at| at == point) => {
                Some(component)
            }
            _ => None,
        })
    }

    async fn provider(self, name: &ProviderId) -> Result<Provider, AdminError> {
        if self.components.provides(name) {
            return Ok(Provider::Unchecked);
        }
        let extensions = self.tx.extensions();
        let Some(extension) = extensions.get_by_name(self.realm, name).await? else {
            return Ok(Provider::Unchecked);
        };
        let Some(module) = extensions.get_module(self.realm, &extension.module).await? else {
            return Ok(Provider::Unusable(field::UNKNOWN_MODULE.to_owned()));
        };
        let inspected = self
            .components
            .inspect(self.realm.tenant_id(), &extension.module, module.bytes)
            .await;
        Ok(
            inspected.map_or_else(Provider::Unusable, |component| Provider::Component {
                points: component.description().points,
                component,
            }),
        )
    }
}

/// What a use's provider is to the realm.
enum Provider {
    /// The server's own, or none of the realm's installations.
    Unchecked,
    /// An installation whose component the server does not run, and why.
    Unusable(String),
    Component {
        points: Vec<String>,
        component: Arc<dyn InspectedComponent>,
    },
}

impl Provider {
    fn refusal(&self, component_use: &ComponentUse<'_>) -> Option<Refused> {
        let provider = || component_use.at.at(component_use.provider_member);
        match self {
            Self::Unchecked => None,
            Self::Unusable(reason) => Some(malformed(provider(), reason)),
            Self::Component { points, .. }
                if !points.iter().any(|point| point == component_use.point) =>
            {
                Some(malformed(provider(), field::UNSUPPORTED_POINT))
            }
            Self::Component { component, .. } => component
                .check_usage(component_use.config)
                .err()
                .map(|reason| malformed(component_use.at.at(field::CONFIG), &reason)),
        }
    }
}

/// Fails with the refusals of [`RealmInstallations::refusals`] for the request's realm.
pub(crate) async fn check_uses<P>(
    request: &AdminRequest<P>,
    uses: impl IntoIterator<Item = ComponentUse<'_>>,
) -> Result<(), AdminError> {
    let installations = RealmInstallations {
        tx: request.tx.as_ref(),
        realm: request.context(),
        components: request.state.components(),
    };
    let refusals = installations.refusals(uses).await?;
    validated((), refusals).map_err(AdminError::validation)
}
