mod password;
mod recovery_codes;
mod terms;
mod totp;
mod verify_email;
mod webauthn;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use kc_model::vocabulary::required_action;
use kc_model::{Alias, AuthenticationSession, ProviderId, Realm, RequiredAction, StringMap, User};

pub use self::password::UpdatePassword;
pub(crate) use self::password::{
    PasswordProblem, confirmed_password, hash as hash_password, store_password,
};
pub use self::recovery_codes::ConfigureRecoveryCodes;
pub use self::terms::TermsAndConditions;
pub use self::totp::ConfigureTotp;
pub use self::verify_email::{RESEND_COOLDOWN, VerifyEmail};
pub use self::webauthn::RegisterWebAuthn;
use crate::engine::FlowContext;
use crate::error::AuthResult;
use crate::form::Form;
use crate::notification::Notification;
use crate::outcome::{Failure, Page};
use crate::vocabulary::note;
use crate::webauthn::{Verifier, native_verifier};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What a required action works with.
#[derive(Clone, Copy)]
pub struct ActionContext<'a> {
    pub flow: FlowContext<'a>,
    pub session: &'a AuthenticationSession,
    pub user: &'a User,
    pub action: &'a RequiredAction,
}

impl fmt::Debug for ActionContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionContext")
            .field("action", &self.action.alias)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionOutcome {
    Completed,
    /// Does not apply to this login; stays pending for later ones.
    Skipped,
    /// Show the page; `notes` are kept on the authentication session until the answer, the
    /// `notifications` are sent once the request's transaction committed.
    Challenge {
        page: Page,
        notes: StringMap,
        notifications: Vec<Notification>,
    },
    /// The user declined; the login cannot complete.
    Refused(Failure),
}

impl ActionOutcome {
    pub fn page(page: Page) -> Self {
        Self::Challenge {
            page,
            notes: StringMap::new(),
            notifications: Vec::new(),
        }
    }
}

/// Something the user has to do before the login completes.
#[async_trait]
pub trait RequiredActionProvider: Send + Sync {
    /// Whether the action is due for `user` without anybody asking for it, e.g. because of a
    /// realm setting.
    fn triggered(&self, _realm: &Realm, _user: &User) -> bool {
        false
    }

    async fn challenge(&self, ctx: &ActionContext<'_>) -> AuthResult<ActionOutcome>;

    /// Handles the answer to the page `challenge` showed.
    async fn process(&self, ctx: &ActionContext<'_>, form: &Form) -> AuthResult<ActionOutcome>;
}

/// How running the pending required actions ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionsResult {
    /// Nothing is pending any more.
    Done {
        session: AuthenticationSession,
        user: User,
    },
    Challenge {
        session: AuthenticationSession,
        page: Page,
        notifications: Vec<Notification>,
    },
    Failed {
        session: AuthenticationSession,
        failure: Failure,
    },
}

/// Required action providers by id; runs the actions pending for a user in priority order.
#[derive(Clone, Default)]
pub struct RequiredActions {
    providers: BTreeMap<ProviderId, Arc<dyn RequiredActionProvider>>,
}

impl RequiredActions {
    /// The built-in required actions, registering WebAuthn credentials with the built-in
    /// verifier.
    pub fn built_in() -> Self {
        Self::built_in_with(&native_verifier())
    }

    /// The built-in required actions, registering WebAuthn credentials with `verifier`.
    #[expect(clippy::missing_panics_doc, reason = "built-in provider ids are valid")]
    pub fn built_in_with(verifier: &Verifier) -> Self {
        let id = |raw: &str| ProviderId::parse(raw).expect("built-in provider ids are valid");
        Self::default()
            .with(
                id(required_action::UPDATE_PASSWORD),
                Arc::new(UpdatePassword),
            )
            .with(id(required_action::CONFIGURE_TOTP), Arc::new(ConfigureTotp))
            .with(
                id(required_action::TERMS_AND_CONDITIONS),
                Arc::new(TermsAndConditions),
            )
            .with(id(required_action::VERIFY_EMAIL), Arc::new(VerifyEmail))
            .with(
                id(required_action::WEBAUTHN_REGISTER),
                Arc::new(RegisterWebAuthn::security_key(verifier.clone())),
            )
            .with(
                id(required_action::WEBAUTHN_REGISTER_PASSWORDLESS),
                Arc::new(RegisterWebAuthn::passkey(verifier.clone())),
            )
            .with(
                id(required_action::CONFIGURE_RECOVERY_CODES),
                Arc::new(ConfigureRecoveryCodes),
            )
    }

    #[must_use]
    pub fn with(self, id: ProviderId, provider: Arc<dyn RequiredActionProvider>) -> Self {
        Self {
            providers: self.providers.into_iter().chain([(id, provider)]).collect(),
        }
    }

    /// Runs the actions pending for `user` (their own, those the flow added and those their
    /// providers trigger), enabled in the realm and known here; `answer` answers the page of the
    /// action the session shows.
    pub async fn run(
        &self,
        ctx: FlowContext<'_>,
        session: AuthenticationSession,
        user: User,
        answer: Option<Form>,
    ) -> AuthResult<ActionsResult> {
        let defined = ctx.tx.required_actions().list(ctx.realm.context()).await?;
        self.next(ctx, defined, session, user, answer, BTreeSet::new())
            .await
    }

    fn next<'a>(
        &'a self,
        ctx: FlowContext<'a>,
        defined: Vec<RequiredAction>,
        session: AuthenticationSession,
        user: User,
        answer: Option<Form>,
        skipped: BTreeSet<Alias>,
    ) -> BoxFuture<'a, AuthResult<ActionsResult>> {
        Box::pin(async move {
            let pending = defined
                .iter()
                .filter(|action| action.enabled && !skipped.contains(&action.alias))
                .filter_map(|action| {
                    self.providers
                        .get(&action.provider)
                        .map(|provider| (action, provider))
                })
                .filter(|(action, provider)| {
                    user.required_actions.contains(&action.alias)
                        || session.required_actions.contains(&action.alias)
                        || provider.triggered(ctx.realm, &user)
                })
                .min_by_key(|(action, _)| action.priority);
            let Some((action, provider)) = pending else {
                return Ok(ActionsResult::Done { session, user });
            };
            let action = action.clone();
            let action_ctx = ActionContext {
                flow: ctx,
                session: &session,
                user: &user,
                action: &action,
            };
            let shown = session.notes.get(note::REQUIRED_ACTION) == Some(&action.alias.to_string());
            let outcome = match answer.as_ref().filter(|_| shown) {
                Some(form) => provider.process(&action_ctx, form).await?,
                None => provider.challenge(&action_ctx).await?,
            };
            match outcome {
                ActionOutcome::Completed => {
                    let (session, user) = completed(ctx, session, user, &action.alias).await?;
                    self.next(ctx, defined, session, user, None, skipped).await
                }
                ActionOutcome::Skipped => {
                    let skipped = skipped.into_iter().chain([action.alias]).collect();
                    self.next(ctx, defined, session, user, None, skipped).await
                }
                ActionOutcome::Challenge {
                    page,
                    notes,
                    notifications,
                } => Ok(ActionsResult::Challenge {
                    session: showing(session, &action.alias, notes),
                    page,
                    notifications,
                }),
                ActionOutcome::Refused(failure) => Ok(ActionsResult::Failed { session, failure }),
            }
        })
    }
}

/// Drops `alias` from the user's and the session's pending actions.
async fn completed(
    ctx: FlowContext<'_>,
    session: AuthenticationSession,
    user: User,
    alias: &Alias,
) -> AuthResult<(AuthenticationSession, User)> {
    let user = if user.required_actions.contains(alias) {
        ctx.tx
            .users()
            .update(User {
                required_actions: user
                    .required_actions
                    .into_iter()
                    .filter(|pending| pending != alias)
                    .collect(),
                ..user
            })
            .await?
    } else {
        user
    };
    let session = AuthenticationSession {
        required_actions: session
            .required_actions
            .into_iter()
            .filter(|pending| pending != alias)
            .collect(),
        notes: session
            .notes
            .into_iter()
            .filter(|(key, _)| key != note::REQUIRED_ACTION)
            .collect(),
        ..session
    };
    Ok((session, user))
}

fn showing(
    session: AuthenticationSession,
    alias: &Alias,
    notes: StringMap,
) -> AuthenticationSession {
    AuthenticationSession {
        notes: session
            .notes
            .into_iter()
            .chain(notes)
            .chain([(note::REQUIRED_ACTION.to_owned(), alias.to_string())])
            .collect(),
        ..session
    }
}

impl fmt::Debug for RequiredActions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequiredActions")
            .field("providers", &self.providers.keys().collect::<Vec<_>>())
            .finish()
    }
}
