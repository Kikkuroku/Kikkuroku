use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use kc_core::BreachedPasswords;
use kc_core::user_profile::ValidatorRegistry;
use kc_crypto::HashVerifiers;
use kc_crypto::x509::Certificate;
use kc_federation::Federations;
use kc_model::{
    AuthenticationFlow, AuthenticationSession, Client, CredentialKind, FlowStep, ProviderId,
    Quotas, Realm, Requirement, ScopeName, StepAction, StringMap, Timestamp, User, UserSession,
};
use kc_storage::TenantTransaction;
use url::Url;

use crate::compensation::{Compensation, Compensations};
use crate::config::ConfigError;
use crate::error::AuthResult;
use crate::form::Form;
use crate::human::Widget;
use crate::level::LevelGuard;
use crate::outcome::{FormError, Outcome, Page};

/// About the browser request a flow runs for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginRequest {
    pub now: Timestamp,
    pub ip_address: Option<IpAddr>,
    /// The browser's live single sign-on session, when its cookie carried one.
    pub sso: Option<UserSession>,
    /// The realm's issuer; WebAuthn takes the origin and the default relying party id from it.
    pub issuer: Url,
    /// The browser's TLS client certificate, from a trusted proxy and, when the server trusts
    /// authorities, chaining to one of them.
    pub client_certificate: Option<Certificate>,
    /// What steps did outside the request's transaction, to undo when it does not commit.
    pub compensations: Compensations,
}

/// What a step works with.
#[derive(Clone, Copy)]
pub struct StepContext<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    pub client: &'a Client,
    pub request: &'a LoginRequest,
    /// The client scopes the login requests.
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
    /// The top-level flow being run.
    pub flow: &'a AuthenticationFlow,
    pub session: &'a AuthenticationSession,
    /// The user identified by earlier steps.
    pub user: Option<&'a User>,
    pub step: &'a FlowStep,
    /// The steps of the flow `step` belongs to.
    pub siblings: &'a [FlowStep],
    pub config: Option<&'a StringMap>,
    pub registry: &'a Registry,
}

impl StepContext<'_> {
    /// Has `compensation` run when the transaction carrying this step's work does not commit;
    /// nothing runs when it does. For what the step did outside the transaction.
    pub fn compensate(&self, compensation: Box<dyn Compensation>) {
        self.request.compensations.register(compensation);
    }
}

impl fmt::Debug for StepContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepContext")
            .field("realm", &self.realm.name)
            .field("client", &self.client.client_id)
            .field("step", &self.step.id)
            .finish_non_exhaustive()
    }
}

/// A step that checks something about the user.
#[async_trait]
pub trait Authenticator: Send + Sync {
    /// Runs only after an earlier step identified the user.
    fn requires_user(&self) -> bool;

    /// Whether `user` has what the step checks, e.g. an OTP credential.
    async fn configured_for(&self, _ctx: &StepContext<'_>, _user: &User) -> AuthResult<bool> {
        Ok(true)
    }

    /// The required action that sets the step up for a user who is not configured.
    fn setup_action(&self) -> Option<&'static str> {
        None
    }

    /// The kind of credential the step checks.
    fn credential_kind(&self) -> Option<CredentialKind> {
        None
    }

    /// Whether `config` is a configuration the step can run with; flows are checked with it
    /// before they are stored.
    fn check_config(&self, _config: Option<&StringMap>) -> Result<(), ConfigError> {
        Ok(())
    }

    /// The message key naming the step among the ways to authenticate users may choose from
    /// ("try another way"); steps without one are not offered.
    fn label(&self) -> Option<&'static str> {
        None
    }

    async fn authenticate(&self, ctx: &StepContext<'_>) -> AuthResult<Outcome>;

    /// Handles the answer to the page `authenticate` showed.
    async fn action(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Outcome>;
}

/// Decides whether the conditional sub-flow it belongs to runs.
#[async_trait]
pub trait Condition: Send + Sync {
    async fn matches(&self, ctx: &StepContext<'_>) -> AuthResult<bool>;

    /// Whether `config` is a configuration the condition can run with; flows are checked with
    /// it before they are stored.
    fn check_config(&self, _config: Option<&StringMap>) -> Result<(), ConfigError> {
        Ok(())
    }

    /// The level of authentication the sub-flow reaches when the condition matched and the
    /// sub-flow succeeded; read from the step's configuration.
    fn level(&self, _config: Option<&StringMap>) -> Result<Option<LevelGuard>, ConfigError> {
        Ok(None)
    }
}

/// Shows the steps of a form sub-flow as one page, e.g. registration.
pub trait FormPage: Send + Sync {
    /// The page with what the user submitted (`None` before the first answer) and what is
    /// wrong with it.
    fn page(&self, ctx: &StepContext<'_>, submitted: Option<&Form>, errors: Vec<FormError>)
    -> Page;
}

/// A step of a form sub-flow: every action checks the submitted form first, and only when all
/// of them accepted it do they act on it, in step order.
#[async_trait]
pub trait FormAction: Send + Sync {
    /// Whether `config` is a configuration the action can run with; flows are checked with it
    /// before they are stored.
    fn check_config(&self, _config: Option<&StringMap>) -> Result<(), ConfigError> {
        Ok(())
    }

    /// The human check the form's page shows for this action, if it runs one.
    fn human_check(&self, _config: Option<&StringMap>) -> Option<Widget> {
        None
    }

    /// What is wrong with the parts of `form` this action handles; empty when nothing is.
    async fn validate(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Vec<FormError>>;

    /// Acts on the accepted `form`; `Some` identifies the user, e.g. one the action created.
    async fn success(&self, ctx: &StepContext<'_>, form: &Form) -> AuthResult<Option<User>>;
}

#[derive(Clone)]
pub enum Provider {
    Authenticator(Arc<dyn Authenticator>),
    Condition(Arc<dyn Condition>),
    /// Renders a form sub-flow (`SubFlow::form`).
    Form(Arc<dyn FormPage>),
    /// A step of a form sub-flow.
    FormAction(Arc<dyn FormAction>),
}

/// Flow step providers by id.
#[derive(Clone, Default)]
pub struct Registry {
    providers: BTreeMap<ProviderId, Provider>,
}

impl Registry {
    #[must_use]
    pub fn with(self, id: ProviderId, provider: Provider) -> Self {
        Self {
            providers: self.providers.into_iter().chain([(id, provider)]).collect(),
        }
    }

    pub fn get(&self, id: &ProviderId) -> Option<&Provider> {
        self.providers.get(id)
    }

    /// Every provider, by id.
    pub fn providers(&self) -> impl Iterator<Item = (&ProviderId, &Provider)> {
        self.providers.iter()
    }

    pub fn is_condition(&self, id: &ProviderId) -> bool {
        matches!(self.get(id), Some(Provider::Condition(_)))
    }

    /// The kinds of credentials the enabled steps of `flow` check, outside disabled sub-flows.
    pub fn credential_kinds(&self, flow: &AuthenticationFlow) -> BTreeSet<CredentialKind> {
        self.checked_kinds(&flow.steps)
    }

    fn checked_kinds(&self, steps: &[FlowStep]) -> BTreeSet<CredentialKind> {
        steps
            .iter()
            .filter(|step| step.requirement != Requirement::Disabled)
            .flat_map(|step| match &step.action {
                StepAction::Authenticator { provider, .. } => match self.get(provider) {
                    Some(Provider::Authenticator(authenticator)) => {
                        authenticator.credential_kind().into_iter().collect()
                    }
                    _ => BTreeSet::new(),
                },
                StepAction::SubFlow(sub_flow) => self.checked_kinds(&sub_flow.steps),
            })
            .collect()
    }
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Authenticator(_) => "Authenticator",
            Self::Condition(_) => "Condition",
            Self::Form(_) => "Form",
            Self::FormAction(_) => "FormAction",
        })
    }
}

impl fmt::Debug for Registry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registry")
            .field("providers", &self.providers.keys().collect::<Vec<_>>())
            .finish()
    }
}
