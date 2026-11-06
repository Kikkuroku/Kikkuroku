use std::sync::Arc;

use wasmtime::Store;
use wasmtime::component::Instance;

use crate::bindings::authenticator::AuthenticatorComponentIndices;
use crate::bindings::authenticator::exports::kikkuroku::extension::authenticator::{
    Decision, Step,
};
use crate::bindings::plugin::kikkuroku::extension::types::Failure;
use crate::error::WasmResult;
use crate::host::HostState;
use crate::outbound::Calls;
use crate::runtime::Runtime;

use super::Component;
use super::run::{absent, instance, trapped, within};

/// What a component deciding flow steps exports, and what it told about its steps.
pub(super) struct Steps {
    pub(super) indices: AuthenticatorComponentIndices,
    pub(super) requires_user: bool,
}

/// What a step is asked: to begin, or to judge the answer to its page.
pub(crate) enum StepQuestion<'a> {
    Authenticate,
    Action(&'a [(String, String)]),
}

/// Whether a component exporting `authenticator` (`indices`) runs its steps only after an
/// earlier one identified the user; `false` for other components.
pub(super) async fn requires_user(
    indices: Option<&AuthenticatorComponentIndices>,
    store: &mut Store<HostState>,
    instance: &Instance,
) -> WasmResult<bool> {
    let Some(indices) = indices else {
        return Ok(false);
    };
    let exports = indices
        .load(&mut *store, instance)
        .map_err(|error| trapped(&error, store))?;
    exports
        .kikkuroku_extension_authenticator()
        .call_requires_user(&mut *store)
        .await
        .map_err(|error| trapped(&error, store))
}

impl Component {
    /// Whether the component decides flow steps (`authenticator`).
    pub fn decides_steps(&self) -> bool {
        self.loaded.steps.is_some()
    }

    /// Whether its steps run only after an earlier one identified the user.
    pub fn requires_user(&self) -> bool {
        self.loaded
            .steps
            .as_ref()
            .is_some_and(|steps| steps.requires_user)
    }

    pub(crate) async fn decide(
        &self,
        runtime: &Runtime,
        (tenant, hosts): (&str, &Arc<[String]>),
        step: &Step,
        question: StepQuestion<'_>,
    ) -> WasmResult<Result<Decision, Failure>> {
        let steps = self
            .loaded
            .steps
            .as_ref()
            .ok_or_else(|| absent("authenticator"))?;
        let calls = Calls::new(
            runtime.client().clone(),
            Arc::clone(hosts),
            runtime.limits().http,
        );
        within(runtime, async {
            let (mut store, instance) =
                instance(runtime, &self.loaded.pre, &self.name, tenant, Some(calls)).await?;
            let exports = steps
                .indices
                .load(&mut store, &instance)
                .map_err(|error| trapped(&error, &store))?;
            let authenticator = exports.kikkuroku_extension_authenticator();
            match question {
                StepQuestion::Authenticate => {
                    authenticator.call_authenticate(&mut store, step).await
                }
                StepQuestion::Action(form) => {
                    authenticator.call_action(&mut store, step, form).await
                }
            }
            .map_err(|error| trapped(&error, &store))
        })
        .await
    }
}
