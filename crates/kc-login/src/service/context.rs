use std::collections::BTreeSet;

use kc_authn::level::FlowLevels;
use kc_authn::{AuthError, FlowContext, LoginRequest};
use kc_model::{AuthenticationFlow, Client, ScopeName};

use crate::error::{LoginError, LoginResult};
use crate::flows::LoginFlow;

use super::LoginService;
use super::browser::Browser;

impl LoginService {
    /// The realm flow `login_flow` runs for `client`.
    pub(super) async fn flow(
        &self,
        browser: Browser<'_>,
        client: &Client,
        login_flow: LoginFlow,
    ) -> LoginResult<AuthenticationFlow> {
        match login_flow.flow_id(browser.realm, client) {
            Some(id) => {
                browser
                    .tx
                    .authentication_flows()
                    .get(browser.realm.context(), id)
                    .await?
            }
            None => None,
        }
        .ok_or_else(|| LoginError::internal("the realm lacks the session's flow"))
    }

    /// The levels of authentication `flow` guards.
    pub(super) fn levels(&self, flow: &AuthenticationFlow) -> LoginResult<FlowLevels> {
        Ok(FlowLevels::of(flow, self.engine.registry()).map_err(AuthError::from)?)
    }

    /// What the flows and required actions of a login at `client` run against.
    pub(super) fn flow_context<'a>(
        &'a self,
        browser: Browser<'a>,
        client: &'a Client,
        request: &'a LoginRequest,
        scopes: &'a BTreeSet<ScopeName>,
    ) -> FlowContext<'a> {
        FlowContext {
            tx: browser.tx,
            realm: browser.realm,
            client,
            request,
            scopes,
            validators: &self.validators,
            federation: &self.federations,
            verifiers: &self.verifiers,
            breaches: self.breaches.get(),
            quotas: *browser.quotas,
        }
    }
}
