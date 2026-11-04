use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use kc_core::user_profile::{AsyncValidator, CustomViolation};
use kc_model::{RealmContext, StringMap};
use serde_json::Value;

use crate::bindings::plugin::kikkuroku::extension::types::CallContext;
use crate::bindings::profile_validator::exports::kikkuroku::extension::profile_validator::ValueCheck;
use crate::component::{Component, declined};
use crate::error::WasmResult;
use crate::point::ExtensionPoint;
use crate::runtime::Runtime;

/// A profile validator a component implements, run with its installation settings. A call that
/// fails refuses the value as invalid and logs why.
pub struct ComponentValidator {
    runtime: Arc<Runtime>,
    component: Arc<Component>,
    installation: String,
}

impl ComponentValidator {
    /// Fails when `installation` are not settings the component takes.
    pub fn new(
        runtime: Arc<Runtime>,
        component: Arc<Component>,
        installation: &Value,
    ) -> WasmResult<Self> {
        component.check_installation(installation)?;
        Ok(Self {
            runtime,
            component,
            installation: installation.to_string(),
        })
    }

    fn refused(&self, error: &dyn fmt::Display) -> CustomViolation {
        tracing::error!(component = self.component.name(), %error, "profile validator failure");
        CustomViolation::invalid_value()
    }
}

#[async_trait]
impl AsyncValidator for ComponentValidator {
    async fn check(
        &self,
        realm: RealmContext,
        config: &StringMap,
        value: &str,
    ) -> Result<(), CustomViolation> {
        self.component
            .check_usage(config)
            .map_err(|error| self.refused(&error))?;
        let tenant = realm.tenant_id().to_string();
        let check = ValueCheck {
            context: CallContext {
                tenant: tenant.clone(),
                realm: realm.realm_id().to_string(),
            },
            installation: self.installation.clone(),
            settings: config
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
            value: value.to_owned(),
        };
        let started = Instant::now();
        let checked = self
            .component
            .check_value(&self.runtime, &tenant, &check)
            .await
            .and_then(|answer| answer.map_err(|failure| declined(&failure)));
        self.component.report(
            &self.runtime,
            (&tenant, &check.context.realm),
            ExtensionPoint::ProfileValidator,
            started,
            &checked,
        );
        match checked {
            Ok(None) => Ok(()),
            Ok(Some(violation)) => {
                Err(CustomViolation::new(violation.message).with_parameters(violation.parameters))
            }
            Err(error) => Err(self.refused(&error)),
        }
    }
}

impl fmt::Debug for ComponentValidator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComponentValidator")
            .field("component", &self.component)
            .finish_non_exhaustive()
    }
}
