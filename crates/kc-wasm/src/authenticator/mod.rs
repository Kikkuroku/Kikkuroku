mod translate;

use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use kc_authn::component::{ComponentError, StepCall, StepComponent, StepDecision};
use kc_model::StringMap;
use serde_json::Value;

use crate::component::{Component, StepQuestion, declined};
use crate::error::WasmResult;
use crate::point::ExtensionPoint;
use crate::runtime::Runtime;

/// Flow steps a component decides, run with its installation settings.
pub struct ComponentStep {
    runtime: Arc<Runtime>,
    component: Arc<Component>,
    installation: String,
    hosts: Arc<[String]>,
}

impl ComponentStep {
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
        call: StepCall<'_>,
        question: StepQuestion<'_>,
    ) -> Result<StepDecision, ComponentError> {
        let step = translate::step(&call, &self.installation);
        let tenant = &step.context.tenant;
        let started = Instant::now();
        let decided = self
            .component
            .decide(&self.runtime, (tenant, &self.hosts), &step, question)
            .await
            .and_then(|answer| answer.map_err(|failure| declined(&failure)))
            .map(translate::decision);
        self.component.report(
            &self.runtime,
            (tenant, &step.context.realm),
            ExtensionPoint::Authenticator,
            started,
            &decided,
        );
        decided.map_err(ComponentError::new)
    }
}

#[async_trait]
impl StepComponent for ComponentStep {
    fn requires_user(&self) -> bool {
        self.component.requires_user()
    }

    fn check_settings(&self, settings: Option<&StringMap>) -> Result<(), ComponentError> {
        settings
            .map_or_else(
                || self.component.check_usage(&StringMap::new()),
                |settings| self.component.check_usage(settings),
            )
            .map_err(ComponentError::new)
    }

    async fn authenticate(&self, call: StepCall<'_>) -> Result<StepDecision, ComponentError> {
        self.decide(call, StepQuestion::Authenticate).await
    }

    async fn action(
        &self,
        call: StepCall<'_>,
        form: &[(String, String)],
    ) -> Result<StepDecision, ComponentError> {
        self.decide(call, StepQuestion::Action(form)).await
    }
}

impl fmt::Debug for ComponentStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComponentStep")
            .field("component", &self.component)
            .finish_non_exhaustive()
    }
}
