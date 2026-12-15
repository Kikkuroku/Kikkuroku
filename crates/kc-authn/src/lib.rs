#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

pub mod builtin;
mod check;
mod compensation;
pub mod component;
mod config;
mod engine;
mod error;
mod form;
pub mod human;
pub mod level;
mod notification;
mod outcome;
pub mod profile_form;
mod provider;
pub mod required_action;
pub mod vocabulary;
mod webauthn;

pub use check::{FlowProblem, StepPath, StepProblem};
pub use compensation::{Compensation, Compensations};
pub use config::{ConfigEntries, ConfigError, ConfigErrorKind, StepConfig, check_config};
pub use engine::{FlowContext, FlowEngine, FlowResult, Run};
pub use error::{AuthError, AuthErrorKind, AuthResult};
pub use form::Form;
pub use human::{HumanCheck, HumanChecks, Widget};
pub use notification::Notification;
pub use outcome::{
    AuthenticatorChoice, ConsentLasting, CredentialChoice, CurrentPassword, Duplicate, Failure,
    FieldGroup, FieldInput, FieldOption, FormError, FormField, Message, OrganizationChoice,
    Outcome, Page, Redirect,
};
pub use provider::{
    Authenticator, Condition, FormAction, FormPage, LoginRequest, Provider, Registry, StepContext,
};
pub use required_action::{
    ActionContext, ActionEvent, ActionOutcome, ActionsResult, ActionsRun, CredentialAction,
    RequiredActionProvider, RequiredActions, requested_action_shown, requested_action_status,
};
pub use webauthn::{Verifier, native_verifier};
