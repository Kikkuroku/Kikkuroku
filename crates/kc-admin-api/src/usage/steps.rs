use std::sync::Arc;

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt, stream};
use kc_authn::Registry;
use kc_authn::component::{ComponentError, StepCall, StepComponent, StepDecision};
use kc_model::{FlowStep, ProviderId, StringMap};

use super::RealmInstallations;
use crate::components::InspectedComponent;
use crate::error::AdminError;
use crate::vocabulary::point;

const CHECKED_ONLY: &str = "a step component checked by the admin API does not run";

impl RealmInstallations<'_> {
    /// `registry` with the steps of `steps` it lacks that the realm installed: components
    /// implementing `authenticator`, which check their steps' settings with their usage schema.
    /// Names of no such installation stay unknown.
    pub(crate) async fn with_steps(
        self,
        registry: &Registry,
        steps: &[FlowStep],
    ) -> Result<Registry, AdminError> {
        let found: Vec<(ProviderId, Arc<dyn StepComponent>)> =
            stream::iter(registry.lacking(steps))
                .then(|name| async move {
                    let component = self.implementing(name, point::AUTHENTICATOR).await?;
                    Ok::<_, AdminError>(component.map(|component| {
                        (
                            name.clone(),
                            Arc::new(Checked(component)) as Arc<dyn StepComponent>,
                        )
                    }))
                })
                .try_filter_map(|found| std::future::ready(Ok(found)))
                .try_collect()
                .await?;
        Ok(registry.clone().with_steps(found))
    }
}

/// A realm's step component as flows are checked against it.
struct Checked(Arc<dyn InspectedComponent>);

#[async_trait]
impl StepComponent for Checked {
    fn requires_user(&self) -> bool {
        false
    }

    fn check_settings(&self, settings: Option<&StringMap>) -> Result<(), ComponentError> {
        settings
            .map_or_else(
                || self.0.check_usage(&StringMap::new()),
                |settings| self.0.check_usage(settings),
            )
            .map_err(ComponentError::new)
    }

    async fn authenticate(&self, _: StepCall<'_>) -> Result<StepDecision, ComponentError> {
        Err(ComponentError::new(CHECKED_ONLY))
    }

    async fn action(
        &self,
        _: StepCall<'_>,
        _: &[(String, String)],
    ) -> Result<StepDecision, ComponentError> {
        Err(ComponentError::new(CHECKED_ONLY))
    }
}
