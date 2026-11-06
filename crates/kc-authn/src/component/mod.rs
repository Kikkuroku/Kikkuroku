//! Flow steps and required actions whose pages and decisions come from a component outside
//! the server's code, such as a WebAssembly component: it describes its pages as data, and the
//! server keeps its state.

mod action;
mod call;
mod page;
mod realm;
mod required_action;
mod state;
mod step;

use std::error::Error;
use std::fmt;

use async_trait::async_trait;
use kc_model::{ClientIdentifier, Locale, RealmContext, StringMap, User};

use crate::error::{AuthError, AuthErrorKind};

pub use self::action::{ActionCall, ActionComponent, ActionDecision};
pub use self::page::{
    ComponentField, ComponentInput, ComponentPage, MAX_FIELDS, MAX_NAME, MAX_OPTIONS, MAX_TEXT,
};
pub(crate) use self::realm::with_realm_steps;
pub use self::realm::{RealmActions, RealmSteps};
pub use self::required_action::ComponentRequiredAction;
pub use self::state::{MAX_STATE_ENTRIES, MAX_STATE_VALUE};
pub use self::step::ComponentAuthenticator;

/// What a step component is called with.
#[derive(Debug, Clone, Copy)]
pub struct StepCall<'a> {
    pub realm: RealmContext,
    /// The settings of the step in the flow.
    pub settings: &'a StringMap,
    pub client: &'a ClientIdentifier,
    /// The user earlier steps identified.
    pub user: Option<&'a User>,
    /// The locales its pages should be in, most preferred first.
    pub locales: &'a [Locale],
    /// What the step's last challenge kept.
    pub state: &'a StringMap,
}

/// What a step component decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepDecision {
    Success,
    /// The username the step learned; the server looks the user up.
    Identified(String),
    /// Show `page`, keeping `state` until the answer.
    Challenge {
        page: ComponentPage,
        state: StringMap,
    },
    /// The step does not apply to this login.
    Attempted,
    /// The answer was wrong: show `page` again, counting a failed login of the user.
    Failed {
        page: ComponentPage,
        state: StringMap,
    },
    /// The user may not go on.
    Denied,
}

/// Why a step component did not decide; the login fails with a server error.
#[derive(Debug)]
pub struct ComponentError(Box<dyn Error + Send + Sync>);

impl ComponentError {
    pub fn new(reason: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self(reason.into())
    }
}

impl fmt::Display for ComponentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Error for ComponentError {}

/// A component that did not decide fails the login with a server error.
fn failed(error: ComponentError) -> AuthError {
    AuthError::new(AuthErrorKind::Component, error)
}

/// A step component, as the flow engine calls it.
#[async_trait]
pub trait StepComponent: Send + Sync {
    /// Whether the step runs only after an earlier one identified the user.
    fn requires_user(&self) -> bool;

    /// Whether `settings` are settings of the step the component takes.
    fn check_settings(&self, settings: Option<&StringMap>) -> Result<(), ComponentError>;

    async fn authenticate(&self, call: StepCall<'_>) -> Result<StepDecision, ComponentError>;

    /// The answer to the page the step showed: the submitted fields.
    async fn action(
        &self,
        call: StepCall<'_>,
        form: &[(String, String)],
    ) -> Result<StepDecision, ComponentError>;
}
