use async_trait::async_trait;
use kc_model::{ClientIdentifier, Locale, RealmContext, StringMap, User};

use super::{ComponentError, ComponentPage};

/// What a required action component is called with.
#[derive(Debug, Clone, Copy)]
pub struct ActionCall<'a> {
    pub realm: RealmContext,
    /// The settings of the action in the realm.
    pub settings: &'a StringMap,
    pub client: &'a ClientIdentifier,
    pub user: &'a User,
    /// The locales its pages should be in, most preferred first.
    pub locales: &'a [Locale],
    /// What the action's last challenge kept.
    pub state: &'a StringMap,
    /// The parameter of the client's request for the action (`kc_action=alias:parameter`).
    pub parameter: Option<&'a str>,
}

/// What a required action component decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionDecision {
    /// The user did it; it is no longer pending for them.
    Completed,
    /// Show `page`, keeping `state` until the answer.
    Challenge {
        page: ComponentPage,
        state: StringMap,
    },
    /// Not for this login; it stays pending for later ones.
    Skipped,
    /// The user declined; the login cannot complete.
    Refused,
}

/// A required action component, as the server runs the realm's required actions with it.
#[async_trait]
pub trait ActionComponent: Send + Sync {
    /// Whether applications may ask signed-in users to go through the action (`kc_action`).
    fn initiated_by_applications(&self) -> bool;

    /// Whether `settings` are settings of the action the component takes.
    fn check_settings(&self, settings: &StringMap) -> Result<(), ComponentError>;

    /// Whether the action is due though neither the user nor the login lists it.
    async fn triggered(&self, call: ActionCall<'_>) -> Result<bool, ComponentError>;

    async fn challenge(&self, call: ActionCall<'_>) -> Result<ActionDecision, ComponentError>;

    /// The answer to the page the action showed: the submitted fields.
    async fn process(
        &self,
        call: ActionCall<'_>,
        form: &[(String, String)],
    ) -> Result<ActionDecision, ComponentError>;
}
