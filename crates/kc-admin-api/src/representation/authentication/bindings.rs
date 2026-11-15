use kc_model::realm::FlowBindings;
use kc_model::{AuthenticationFlowId, FlowKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::vocabulary::field;

/// The flows the realm runs, by id; unset: none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FlowBindingsRepresentation {
    #[serde(default)]
    pub browser: Option<AuthenticationFlowId>,
    #[serde(default)]
    pub registration: Option<AuthenticationFlowId>,
    #[serde(default)]
    pub reset_credentials: Option<AuthenticationFlowId>,
    /// A client authentication flow.
    #[serde(default)]
    pub client_authentication: Option<AuthenticationFlowId>,
    #[serde(default)]
    pub first_broker_login: Option<AuthenticationFlowId>,
}

impl From<&FlowBindings> for FlowBindingsRepresentation {
    fn from(bindings: &FlowBindings) -> Self {
        Self {
            browser: bindings.browser,
            registration: bindings.registration,
            reset_credentials: bindings.reset_credentials,
            client_authentication: bindings.client_authentication,
            first_broker_login: bindings.first_broker_login,
        }
    }
}

impl From<FlowBindingsRepresentation> for FlowBindings {
    fn from(bindings: FlowBindingsRepresentation) -> Self {
        Self {
            browser: bindings.browser,
            registration: bindings.registration,
            reset_credentials: bindings.reset_credentials,
            client_authentication: bindings.client_authentication,
            first_broker_login: bindings.first_broker_login,
        }
    }
}

impl FlowBindingsRepresentation {
    /// Each binding with its member and the kind of flow it takes.
    #[must_use]
    pub fn members(&self) -> [(&'static str, Option<AuthenticationFlowId>, FlowKind); 5] {
        [
            (field::BROWSER, self.browser, FlowKind::User),
            (field::REGISTRATION, self.registration, FlowKind::User),
            (
                field::RESET_CREDENTIALS,
                self.reset_credentials,
                FlowKind::User,
            ),
            (
                field::CLIENT_AUTHENTICATION,
                self.client_authentication,
                FlowKind::Client,
            ),
            (
                field::FIRST_BROKER_LOGIN,
                self.first_broker_login,
                FlowKind::User,
            ),
        ]
    }
}
