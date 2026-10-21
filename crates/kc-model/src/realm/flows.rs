use serde::{Deserialize, Serialize};

use crate::ids::AuthenticationFlowId;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowBindings {
    pub browser: Option<AuthenticationFlowId>,
    pub registration: Option<AuthenticationFlowId>,
    pub reset_credentials: Option<AuthenticationFlowId>,
    pub client_authentication: Option<AuthenticationFlowId>,
    pub first_broker_login: Option<AuthenticationFlowId>,
}

impl FlowBindings {
    pub fn iter(&self) -> impl Iterator<Item = AuthenticationFlowId> {
        [
            self.browser,
            self.registration,
            self.reset_credentials,
            self.client_authentication,
            self.first_broker_login,
        ]
        .into_iter()
        .flatten()
    }

    pub fn references(&self, flow: AuthenticationFlowId) -> bool {
        self.iter().any(|bound| bound == flow)
    }
}
