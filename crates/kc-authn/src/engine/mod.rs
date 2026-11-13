mod after_outcome;
mod conditions;
mod execute;
mod form;
mod levels;
mod required;
mod state;
mod state_effects;
mod step;
mod walk;

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use kc_core::BreachedPasswords;
use kc_core::user_profile::ValidatorRegistry;
use kc_crypto::HashVerifiers;
use kc_federation::Federations;
use kc_model::{
    AuthenticationFlow, AuthenticationSession, Client, Quotas, Realm, ScopeName, User, UserId,
    UserSessionId,
};
use kc_storage::TenantTransaction;

use crate::component::RealmSteps;
use crate::error::AuthResult;
use crate::form::Form;
use crate::notification::Notification;
use crate::outcome::{Failure, Page, Redirect};
use crate::provider::{LoginRequest, Registry};
use crate::required_action::ActionEvent;

mod another_way;

use self::state::State;
use self::walk::{Purpose, Scope, Target};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What a flow runs against.
#[derive(Clone, Copy)]
pub struct FlowContext<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    pub client: &'a Client,
    pub request: &'a LoginRequest,
    /// The client scopes the login requests (`kc_core::requested_scopes`).
    pub scopes: &'a BTreeSet<ScopeName>,
    /// The user profile's validators, custom ones included.
    pub validators: &'a ValidatorRegistry,
    /// The kinds of user federation provider, which users may come from.
    pub federation: &'a Federations,
    /// What stored passwords are checked with.
    pub verifiers: &'a HashVerifiers,
    /// Whom breached passwords are asked of, when the realm's policy refuses them.
    pub breaches: &'a dyn BreachedPasswords,
    /// How many users the tenant may hold, among others.
    pub quotas: Quotas,
}

impl fmt::Debug for FlowContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlowContext")
            .field("realm", &self.realm.name)
            .field("client", &self.client.client_id)
            .finish_non_exhaustive()
    }
}

/// How a run of a flow ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowResult {
    Authenticated(User),
    /// Waiting for the user's answer to the page.
    Challenge(Page),
    /// Waiting for the browser to come back from where it was sent.
    Redirect(Redirect),
    Failed(Failure),
}

/// The session as the run left it, how the run ended, and the e-mails its steps asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub session: AuthenticationSession,
    pub result: FlowResult,
    pub notifications: Vec<Notification>,
    /// What the steps recorded, e.g. lockouts.
    pub events: Vec<ActionEvent>,
    /// The sessions the steps end, e.g. to keep within a session limit; the login ends them
    /// and tells their clients.
    pub ending: Vec<UserSessionId>,
    /// The page shows one of several ways to authenticate; answering with `try_another_way`
    /// lists the others.
    pub another_way: bool,
    /// The user a rejected answer was given for, e.g. a wrong password, when the flow has
    /// not identified them.
    pub rejected: Option<UserId>,
}

/// Interprets flows the way Keycloak does: required and conditional steps all have to succeed;
/// alternatives count only on a level without required steps, and the first that succeeds is
/// enough. Conditional sub-flows run when all their conditions match; when one succeeds, the
/// levels its matched conditions guard count as reached. A required step the user is not set
/// up for adds the step's setup action instead of failing. Succeeded steps add their
/// authentication method to the session's assurance.
#[derive(Clone, Default)]
pub struct FlowEngine {
    registry: Arc<Registry>,
    /// Where steps the registry lacks are looked up, among the realm's installations.
    realms: Option<Arc<dyn RealmSteps>>,
}

impl fmt::Debug for FlowEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FlowEngine")
            .field("registry", &self.registry)
            .field("realms", &self.realms.is_some())
            .finish()
    }
}

impl FlowEngine {
    pub fn new(registry: Registry) -> Self {
        Self {
            registry: Arc::new(registry),
            realms: None,
        }
    }

    /// The engine also running the steps `realms` installed, under the names flows give them;
    /// they never replace the registry's.
    #[must_use]
    pub fn with_realm_steps(self, realms: Arc<dyn RealmSteps>) -> Self {
        Self {
            realms: Some(realms),
            ..self
        }
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Runs `flow` for `session`; `answer` is the form submitted for the page the session
    /// waits at.
    pub async fn run(
        &self,
        ctx: FlowContext<'_>,
        flow: &AuthenticationFlow,
        session: AuthenticationSession,
        answer: Option<Form>,
    ) -> AuthResult<Run> {
        self.execute(ctx, flow, session, answer, Purpose::Authenticate)
            .await
    }

    /// Runs `flow` for the user `session` names, who signed in already (e.g. through an
    /// identity provider), as [`FlowEngine::run`] does; a flow none of whose steps applied lets
    /// the user through.
    pub async fn confirm(
        &self,
        ctx: FlowContext<'_>,
        flow: &AuthenticationFlow,
        session: AuthenticationSession,
        answer: Option<Form>,
    ) -> AuthResult<Run> {
        self.execute(ctx, flow, session, answer, Purpose::Confirm)
            .await
    }
}
