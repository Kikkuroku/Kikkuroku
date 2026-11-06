use std::sync::Arc;

use wasmtime::Store;
use wasmtime::component::Instance;

use crate::bindings::plugin::kikkuroku::extension::types::Failure;
use crate::bindings::required_action::RequiredActionComponentIndices;
use crate::bindings::required_action::exports::kikkuroku::extension::required_action::{
    Action, Decision,
};
use crate::error::WasmResult;
use crate::host::HostState;
use crate::outbound::Calls;
use crate::runtime::Runtime;

use super::Component;
use super::run::{absent, instance, trapped, within};

/// What a component performing required actions exports, and what it told about them.
pub(super) struct Actions {
    pub(super) indices: RequiredActionComponentIndices,
    pub(super) initiated_by_applications: bool,
}

/// What an action is asked to decide: to show its page, or to judge the answer to it.
pub(crate) enum ActionQuestion<'a> {
    Challenge,
    Process(&'a [(String, String)]),
}

/// Whether applications may ask for the required action a component exporting
/// `required-action` (`indices`) performs; `false` for other components.
pub(super) async fn initiated(
    indices: Option<&RequiredActionComponentIndices>,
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
        .kikkuroku_extension_required_action()
        .call_initiated_by_applications(&mut *store)
        .await
        .map_err(|error| trapped(&error, store))
}

impl Component {
    /// Whether the component performs a required action (`required-action`).
    pub fn performs_actions(&self) -> bool {
        self.loaded.actions.is_some()
    }

    /// Whether applications may ask signed-in users to go through its required action.
    pub fn initiated_by_applications(&self) -> bool {
        self.loaded
            .actions
            .as_ref()
            .is_some_and(|actions| actions.initiated_by_applications)
    }

    fn actions(&self) -> WasmResult<&Actions> {
        self.loaded
            .actions
            .as_ref()
            .ok_or_else(|| absent("required action"))
    }

    pub(crate) async fn triggered(
        &self,
        runtime: &Runtime,
        (tenant, hosts): (&str, &Arc<[String]>),
        action: &Action,
    ) -> WasmResult<Result<bool, Failure>> {
        let actions = self.actions()?;
        let calls = Calls::new(
            runtime.client().clone(),
            Arc::clone(hosts),
            runtime.limits().http,
        );
        within(runtime, async {
            let (mut store, instance) =
                instance(runtime, &self.loaded.pre, &self.name, tenant, Some(calls)).await?;
            actions
                .indices
                .load(&mut store, &instance)
                .map_err(|error| trapped(&error, &store))?
                .kikkuroku_extension_required_action()
                .call_triggered(&mut store, action)
                .await
                .map_err(|error| trapped(&error, &store))
        })
        .await
    }

    pub(crate) async fn act(
        &self,
        runtime: &Runtime,
        (tenant, hosts): (&str, &Arc<[String]>),
        action: &Action,
        question: ActionQuestion<'_>,
    ) -> WasmResult<Result<Decision, Failure>> {
        let actions = self.actions()?;
        let calls = Calls::new(
            runtime.client().clone(),
            Arc::clone(hosts),
            runtime.limits().http,
        );
        within(runtime, async {
            let (mut store, instance) =
                instance(runtime, &self.loaded.pre, &self.name, tenant, Some(calls)).await?;
            let exports = actions
                .indices
                .load(&mut store, &instance)
                .map_err(|error| trapped(&error, &store))?;
            let required_action = exports.kikkuroku_extension_required_action();
            match question {
                ActionQuestion::Challenge => required_action.call_ask(&mut store, action).await,
                ActionQuestion::Process(form) => {
                    required_action.call_process(&mut store, action, form).await
                }
            }
            .map_err(|error| trapped(&error, &store))
        })
        .await
    }
}
