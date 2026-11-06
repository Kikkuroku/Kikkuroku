mod translate;

use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use kc_authn::component::{ActionCall, ActionComponent, ActionDecision, ComponentError};
use kc_model::StringMap;
use serde_json::Value;

use crate::component::{ActionQuestion, Component, declined};
use crate::error::WasmResult;
use crate::point::ExtensionPoint;
use crate::runtime::Runtime;

/// The required action a component performs, run with its installation settings.
pub struct ComponentAction {
    runtime: Arc<Runtime>,
    component: Arc<Component>,
    installation: String,
    hosts: Arc<[String]>,
}

impl ComponentAction {
    /// Fails when `installation` are not settings the component takes.
    pub fn new(
        runtime: Arc<Runtime>,
        component: Arc<Component>,
        installation: &Value,
    ) -> WasmResult<Self> {
        component.check_installation(installation)?;
        Ok(Self {
            runtime,
            hosts: component.granted_hosts(installation)?,
            component,
            installation: installation.to_string(),
        })
    }

    async fn decide(
        &self,
        call: ActionCall<'_>,
        question: ActionQuestion<'_>,
    ) -> Result<ActionDecision, ComponentError> {
        let action = translate::action(&call, &self.installation);
        let tenant = &action.context.tenant;
        let started = Instant::now();
        let decided = self
            .component
            .act(&self.runtime, (tenant, &self.hosts), &action, question)
            .await
            .and_then(|answer| answer.map_err(|failure| declined(&failure)))
            .map(translate::decision);
        self.component.report(
            &self.runtime,
            (tenant, &action.context.realm),
            ExtensionPoint::RequiredAction,
            started,
            &decided,
        );
        decided.map_err(ComponentError::new)
    }
}

#[async_trait]
impl ActionComponent for ComponentAction {
    fn initiated_by_applications(&self) -> bool {
        self.component.initiated_by_applications()
    }

    fn check_settings(&self, settings: &StringMap) -> Result<(), ComponentError> {
        self.component
            .check_usage(settings)
            .map_err(ComponentError::new)
    }

    async fn triggered(&self, call: ActionCall<'_>) -> Result<bool, ComponentError> {
        let action = translate::action(&call, &self.installation);
        let tenant = &action.context.tenant;
        let started = Instant::now();
        let due = self
            .component
            .triggered(&self.runtime, (tenant, &self.hosts), &action)
            .await
            .and_then(|answer| answer.map_err(|failure| declined(&failure)));
        self.component.report(
            &self.runtime,
            (tenant, &action.context.realm),
            ExtensionPoint::RequiredAction,
            started,
            &due,
        );
        due.map_err(ComponentError::new)
    }

    async fn challenge(&self, call: ActionCall<'_>) -> Result<ActionDecision, ComponentError> {
        self.decide(call, ActionQuestion::Challenge).await
    }

    async fn process(
        &self,
        call: ActionCall<'_>,
        form: &[(String, String)],
    ) -> Result<ActionDecision, ComponentError> {
        self.decide(call, ActionQuestion::Process(form)).await
    }
}

impl fmt::Debug for ComponentAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComponentAction")
            .field("component", &self.component)
            .finish_non_exhaustive()
    }
}
