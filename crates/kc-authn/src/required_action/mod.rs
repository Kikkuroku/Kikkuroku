mod current_password;
mod delete_account;
mod delete_credential;
mod elsewhere;
mod link_cooldown;
mod locale;
mod new_password;
mod password;
mod profile;
mod realms;
mod recovery_codes;
mod registry;
mod run;
mod session;
mod terms;
mod totp;
mod update_email;
mod verify_email;
mod webauthn;

use std::fmt;

use async_trait::async_trait;
use kc_federation::Locked;
use kc_model::{
    AuthenticationSession, Credential, CredentialKind, EventKind, RequestedAction, RequiredAction,
    SecretMap, StringMap, User, UserId, UserSessionId,
};

pub use self::delete_account::DeleteAccount;
pub use self::delete_credential::DeleteCredential;
pub use self::locale::UpdateLocale;
pub(crate) use self::new_password::{
    PasswordProblem, confirmed_password, hash as hash_password, store_password,
};
pub use self::password::UpdatePassword;
pub use self::profile::{UpdateProfile, VerifyProfile};
pub use self::recovery_codes::{ConfigureRecoveryCodes, DEFAULT_WARNING_THRESHOLD};
pub use self::registry::RequiredActions;
pub use self::run::{ActionsResult, ActionsRun};
pub use self::session::{requested_action_shown, requested_action_status};
pub use self::terms::TermsAndConditions;
pub use self::totp::ConfigureTotp;
pub use self::update_email::{UpdateEmail, changed_email};
pub use self::verify_email::{RESEND_COOLDOWN, VerifyEmail};
pub use self::webauthn::RegisterWebAuthn;
use crate::engine::FlowContext;
use crate::error::AuthResult;
use crate::form::Form;
use crate::level::Standing;
use crate::notification::Notification;
use crate::outcome::{Failure, Message, Page, Redirect};
use crate::vocabulary::event_detail;

/// What a required action works with.
#[derive(Clone, Copy)]
pub struct ActionContext<'a> {
    pub flow: FlowContext<'a>,
    pub standing: &'a Standing,
    pub session: &'a AuthenticationSession,
    pub user: &'a User,
    pub action: &'a RequiredAction,
    /// The client's request for the action (`kc_action`), when it asked for it.
    pub requested: Option<&'a RequestedAction>,
}

impl ActionContext<'_> {
    /// What the realm may not change of the user, their federation provider owning it.
    pub(crate) async fn locked(&self) -> AuthResult<Locked> {
        Ok(self
            .flow
            .federation
            .locked(self.flow.tx, self.flow.realm, self.user)
            .await?)
    }
}

impl<'a> ActionContext<'a> {
    /// The parameter of the action the client asked for (`kc_action=alias:parameter`).
    pub fn parameter(&self) -> Option<&'a str> {
        self.requested
            .and_then(|requested| requested.parameter.as_deref())
    }
}

impl fmt::Debug for ActionContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionContext")
            .field("action", &self.action.alias)
            .finish_non_exhaustive()
    }
}

/// What a required action or a flow step did, for the realm's events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionEvent {
    pub kind: EventKind,
    /// The user it is about, when not the login's.
    pub user: Option<UserId>,
    pub details: StringMap,
    /// Why the operation failed, when it did.
    pub error: Option<String>,
}

impl ActionEvent {
    pub fn new(kind: EventKind) -> Self {
        Self {
            kind,
            user: None,
            details: StringMap::new(),
            error: None,
        }
    }

    #[must_use]
    pub fn failed(self, error: impl Into<String>) -> Self {
        Self {
            error: Some(error.into()),
            ..self
        }
    }

    #[must_use]
    pub fn for_user(self, user: UserId) -> Self {
        Self {
            user: Some(user),
            ..self
        }
    }

    /// `kind` about `credential`: its kind and id.
    pub fn about_credential(kind: EventKind, credential: &Credential) -> Self {
        Self::new(kind)
            .with_detail(event_detail::CREDENTIAL_TYPE, credential.kind().as_str())
            .with_detail(event_detail::CREDENTIAL_ID, credential.id.to_string())
    }

    #[must_use]
    pub fn with_detail(self, key: &str, value: impl Into<String>) -> Self {
        Self {
            details: self
                .details
                .into_iter()
                .chain([(key.to_owned(), value.into())])
                .collect(),
            ..self
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionOutcome {
    Completed,
    /// Completed; `event` records what changed.
    CompletedWith(ActionEvent),
    /// Completed; `event` records what changed, and the user's `sessions` end.
    CompletedEnding {
        event: ActionEvent,
        sessions: Vec<UserSessionId>,
    },
    /// Does not apply to this login; stays pending for later ones.
    Skipped,
    /// Show the page; `notes` and `secret_notes` are kept on the authentication session until
    /// the answer, the `notifications` are sent and the `events` recorded once the request's
    /// transaction committed.
    Challenge {
        page: Page,
        notes: StringMap,
        secret_notes: SecretMap,
        notifications: Vec<Notification>,
        events: Vec<ActionEvent>,
    },
    /// The user declined; the login cannot complete.
    Refused(Failure),
    /// Send the browser elsewhere; the action runs again once it is back.
    Redirect(Redirect),
    /// The login ends on `message` without answering the client, and the user's sessions
    /// end, e.g. because the action deleted the account; `event` records why.
    Ended {
        message: Message,
        event: ActionEvent,
    },
}

impl ActionOutcome {
    pub fn page(page: Page) -> Self {
        Self::Challenge {
            page,
            notes: StringMap::new(),
            secret_notes: SecretMap::new(),
            notifications: Vec::new(),
            events: Vec::new(),
        }
    }
}

/// What an action does to the user's credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialAction {
    /// Adds a credential of the kind, or replaces the user's single one.
    SetsUp(CredentialKind),
    /// Removes the credential its parameter names.
    Removes,
}

/// Something the user has to do before the login completes.
#[async_trait]
pub trait RequiredActionProvider: Send + Sync {
    /// Whether the action is due without anybody asking for it, e.g. because of a realm
    /// setting.
    async fn triggered(&self, _ctx: &ActionContext<'_>) -> AuthResult<bool> {
        Ok(false)
    }

    /// Whether clients may ask signed-in users to go through the action (`kc_action`).
    fn initiated_by_applications(&self) -> bool {
        false
    }

    fn credential_action(&self) -> Option<CredentialAction> {
        None
    }

    async fn challenge(&self, ctx: &ActionContext<'_>) -> AuthResult<ActionOutcome>;

    /// Handles the answer to the page `challenge` showed.
    async fn process(&self, ctx: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome>;
}
