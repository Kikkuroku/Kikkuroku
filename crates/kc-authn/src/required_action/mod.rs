mod delete_account;
mod delete_credential;
mod locale;
mod password;
mod profile;
mod recovery_codes;
mod terms;
mod totp;
mod update_email;
mod verify_email;
mod webauthn;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt, stream};
use kc_federation::Locked;
use kc_model::vocabulary::{action_status, required_action};
use kc_model::{
    ActionStatus, Alias, AuthenticationSession, Credential, CredentialKind, EventKind, ProviderId,
    RequestedAction, RequiredAction, SecretMap, StringMap, User, UserId,
};

pub use self::delete_account::DeleteAccount;
pub use self::delete_credential::DeleteCredential;
pub use self::locale::UpdateLocale;
pub use self::password::UpdatePassword;
pub(crate) use self::password::{
    PasswordProblem, confirmed_password, hash as hash_password, store_password,
};
pub use self::profile::{UpdateProfile, VerifyProfile};
pub use self::recovery_codes::{ConfigureRecoveryCodes, DEFAULT_WARNING_THRESHOLD};
pub use self::terms::TermsAndConditions;
pub use self::totp::ConfigureTotp;
pub use self::update_email::{UpdateEmail, changed_email};
pub use self::verify_email::{RESEND_COOLDOWN, VerifyEmail};
pub use self::webauthn::RegisterWebAuthn;
use crate::engine::FlowContext;
use crate::error::{AuthError, AuthResult};
use crate::form::Form;
use crate::level::Standing;
use crate::notification::Notification;
use crate::outcome::{Failure, Message, Page, Redirect};
use crate::vocabulary::{event_detail, field, note};
use crate::webauthn::{Verifier, native_verifier};

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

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
}

impl ActionEvent {
    pub fn new(kind: EventKind) -> Self {
        Self {
            kind,
            user: None,
            details: StringMap::new(),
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
    /// Waiting for the browser to come back from where it was sent.
    Redirect {
        session: AuthenticationSession,
        redirect: Redirect,
    },
    /// The login ends on `message` without answering the client; `user`'s sessions end.
    Ended {
        session: AuthenticationSession,
        user: User,
        message: Message,
    },
}

/// How running the required actions ended, with the events the actions recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionsRun {
    pub result: ActionsResult,
    pub events: Vec<ActionEvent>,
}

/// What a run of the required actions works with.
struct Running<'a> {
    ctx: FlowContext<'a>,
    standing: &'a Standing,
    defined: Vec<RequiredAction>,
}

/// What running the actions did so far.
#[derive(Default)]
struct Progress {
    /// Actions that do not apply to this login.
    skipped: BTreeSet<Alias>,
    events: Vec<ActionEvent>,
}

impl Progress {
    fn skipping(self, alias: Alias) -> Self {
        Self {
            skipped: self.skipped.into_iter().chain([alias]).collect(),
            ..self
        }
    }

    fn recording(self, event: ActionEvent) -> Self {
        Self {
            events: self.events.into_iter().chain([event]).collect(),
            ..self
        }
    }

    fn ended(self, result: ActionsResult) -> ActionsRun {
        ActionsRun {
            result,
            events: self.events,
        }
    }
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
            .with(
                id(required_action::DELETE_CREDENTIAL),
                Arc::new(DeleteCredential),
            )
            .with(id(required_action::DELETE_ACCOUNT), Arc::new(DeleteAccount))
            .with(id(required_action::UPDATE_PROFILE), Arc::new(UpdateProfile))
            .with(id(required_action::VERIFY_PROFILE), Arc::new(VerifyProfile))
            .with(id(required_action::UPDATE_EMAIL), Arc::new(UpdateEmail))
            .with(id(required_action::UPDATE_LOCALE), Arc::new(UpdateLocale))
    }

    #[must_use]
    pub fn with(self, id: ProviderId, provider: Arc<dyn RequiredActionProvider>) -> Self {
        Self {
            providers: self.providers.into_iter().chain([(id, provider)]).collect(),
        }
    }

    /// The `kc_action` alias of the first enabled `defined` action doing `action`.
    pub fn offering<'a>(
        &self,
        defined: &'a [RequiredAction],
        action: CredentialAction,
    ) -> Option<&'a Alias> {
        self.offered(defined, action).map(|defined| &defined.alias)
    }

    /// The `kc_action` alias of the enabled `defined` action of `provider`.
    pub fn initiable<'a>(
        &self,
        defined: &'a [RequiredAction],
        provider: &ProviderId,
    ) -> Option<&'a Alias> {
        defined
            .iter()
            .filter(|defined| defined.enabled && defined.provider == *provider)
            .find(|defined| {
                self.providers
                    .get(&defined.provider)
                    .is_some_and(|known| known.initiated_by_applications())
            })
            .map(|defined| &defined.alias)
    }

    /// The realm's action [`RequiredActions::offering`] names, with its configuration.
    pub fn offered<'a>(
        &self,
        defined: &'a [RequiredAction],
        action: CredentialAction,
    ) -> Option<&'a RequiredAction> {
        defined
            .iter()
            .filter(|defined| defined.enabled)
            .find(|defined| {
                self.providers
                    .get(&defined.provider)
                    .is_some_and(|provider| {
                        provider.initiated_by_applications()
                            && provider.credential_action() == Some(action)
                    })
            })
    }

    /// Runs the actions pending for `user` (their own, those the flow added and those their
    /// providers trigger), enabled in the realm and known here; `answer` answers the page of the
    /// action the session shows. `standing` is what the login proved.
    pub async fn run(
        &self,
        ctx: FlowContext<'_>,
        standing: &Standing,
        session: AuthenticationSession,
        user: User,
        answer: Option<Form>,
    ) -> AuthResult<ActionsRun> {
        let defined = ctx.tx.required_actions().list(ctx.realm.context()).await?;
        let session = self.requested(&defined, session);
        let running = Running {
            ctx,
            standing,
            defined,
        };
        self.next(&running, session, user, answer, Progress::default())
            .await
    }

    /// `session` with the action its client asked for pending, taken up once; an action that
    /// is unknown, disabled or not for clients to ask for ends as an error right away.
    fn requested(
        &self,
        defined: &[RequiredAction],
        session: AuthenticationSession,
    ) -> AuthenticationSession {
        let Some(requested) = session.request.action.clone() else {
            return session;
        };
        if session.notes.contains_key(note::ACTION_REQUESTED) {
            return session;
        }
        let runnable = defined
            .iter()
            .filter(|action| action.enabled && action.alias == requested.alias)
            .filter_map(|action| self.providers.get(&action.provider))
            .any(|provider| provider.initiated_by_applications());
        let session = with_notes(
            session,
            [(note::ACTION_REQUESTED, requested.alias.to_string())],
        );
        if runnable {
            AuthenticationSession {
                required_actions: session
                    .required_actions
                    .into_iter()
                    .chain([requested.alias])
                    .collect(),
                ..session
            }
        } else {
            with_status(session, ActionStatus::Error)
        }
    }

    /// The enabled action that is due with the lowest priority: listed for the user or the
    /// login, or triggered, and not skipped.
    async fn pending<'a>(
        &'a self,
        run: &'a Running<'a>,
        session: &AuthenticationSession,
        user: &User,
        progress: &Progress,
    ) -> AuthResult<Option<(&'a RequiredAction, &'a Arc<dyn RequiredActionProvider>)>> {
        let candidates = run
            .defined
            .iter()
            .filter(|action| action.enabled && !progress.skipped.contains(&action.alias))
            .filter_map(|action| {
                self.providers
                    .get(&action.provider)
                    .map(|provider| (action, provider))
            });
        let due: Vec<(&RequiredAction, &Arc<dyn RequiredActionProvider>)> =
            stream::iter(candidates)
                .map(Ok)
                .try_filter_map(|(action, provider)| async move {
                    let listed = user.required_actions.contains(&action.alias)
                        || session.required_actions.contains(&action.alias);
                    let due = listed
                        || provider
                            .triggered(&ActionContext {
                                flow: run.ctx,
                                standing: run.standing,
                                session,
                                user,
                                action,
                                requested: session
                                    .request
                                    .action
                                    .as_ref()
                                    .filter(|requested| requested.alias == action.alias),
                            })
                            .await?;
                    Ok::<_, AuthError>(due.then_some((action, provider)))
                })
                .try_collect()
                .await?;
        Ok(due.into_iter().min_by_key(|(action, _)| action.priority))
    }

    fn next<'a>(
        &'a self,
        run: &'a Running<'a>,
        session: AuthenticationSession,
        user: User,
        answer: Option<Form>,
        progress: Progress,
    ) -> BoxFuture<'a, AuthResult<ActionsRun>> {
        Box::pin(async move {
            let ctx = run.ctx;
            let pending = self.pending(run, &session, &user, &progress).await?;
            let Some((action, provider)) = pending else {
                return Ok(progress.ended(ActionsResult::Done { session, user }));
            };
            let requested = session
                .request
                .action
                .clone()
                .filter(|requested| requested.alias == action.alias);
            let shown = session.notes.get(note::REQUIRED_ACTION) == Some(&action.alias.to_string());
            let answer = answer.filter(|_| shown);
            if requested.is_some()
                && answer
                    .as_ref()
                    .is_some_and(|form| form.get(field::CANCEL_ACTION).is_some())
            {
                let session = with_status(
                    without_action(session, &action.alias),
                    ActionStatus::Cancelled,
                );
                return self.next(run, session, user, None, progress).await;
            }
            let action_ctx = ActionContext {
                flow: ctx,
                standing: run.standing,
                session: &session,
                user: &user,
                action,
                requested: requested.as_ref(),
            };
            let outcome = match answer.as_ref() {
                Some(form) => provider.process(&action_ctx, form).await?,
                None => provider.challenge(&action_ctx).await?,
            };
            let ended = |session: AuthenticationSession, status: ActionStatus| match &requested {
                Some(_) => with_status(session, status),
                None => session,
            };
            match outcome {
                ActionOutcome::Completed => {
                    let (session, user) = completed(ctx, session, user, &action.alias).await?;
                    let session = ended(session, ActionStatus::Success);
                    self.next(run, session, user, None, progress).await
                }
                ActionOutcome::CompletedWith(event) => {
                    let (session, user) = completed(ctx, session, user, &action.alias).await?;
                    let session = ended(session, ActionStatus::Success);
                    self.next(run, session, user, None, progress.recording(event))
                        .await
                }
                ActionOutcome::Skipped => {
                    let session = ended(session, ActionStatus::Error);
                    let progress = progress.skipping(action.alias.clone());
                    self.next(run, session, user, None, progress).await
                }
                ActionOutcome::Challenge {
                    page,
                    notes,
                    secret_notes,
                    notifications,
                    events,
                } => Ok(events
                    .into_iter()
                    .fold(progress, Progress::recording)
                    .ended(ActionsResult::Challenge {
                        session: showing(session, &action.alias, notes, secret_notes),
                        page,
                        notifications,
                    })),
                ActionOutcome::Refused(failure) => {
                    Ok(progress.ended(ActionsResult::Failed { session, failure }))
                }
                ActionOutcome::Redirect(redirect) => Ok(progress.ended(ActionsResult::Redirect {
                    session: showing(session, &action.alias, StringMap::new(), SecretMap::new()),
                    redirect,
                })),
                ActionOutcome::Ended { message, event } => {
                    Ok(progress.recording(event).ended(ActionsResult::Ended {
                        session,
                        user,
                        message,
                    }))
                }
            }
        })
    }
}

/// Drops `alias` from the user's and the session's pending actions; the user is read again, as
/// the action may have changed it.
async fn completed(
    ctx: FlowContext<'_>,
    session: AuthenticationSession,
    user: User,
    alias: &Alias,
) -> AuthResult<(AuthenticationSession, User)> {
    let user = ctx
        .tx
        .users()
        .get(ctx.realm.context(), user.id)
        .await?
        .unwrap_or(user);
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
    Ok((without_action(session, alias), user))
}

/// `session` without `alias` pending or shown.
fn without_action(session: AuthenticationSession, alias: &Alias) -> AuthenticationSession {
    AuthenticationSession {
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
    }
}

fn with_notes<'a>(
    session: AuthenticationSession,
    notes: impl IntoIterator<Item = (&'a str, String)>,
) -> AuthenticationSession {
    AuthenticationSession {
        notes: session
            .notes
            .into_iter()
            .chain(
                notes
                    .into_iter()
                    .map(|(key, value)| (key.to_owned(), value)),
            )
            .collect(),
        ..session
    }
}

fn with_status(session: AuthenticationSession, status: ActionStatus) -> AuthenticationSession {
    with_notes(session, [(note::ACTION_STATUS, status.as_str().to_owned())])
}

/// How the action the client asked for ended; an error unless it was taken up and ended.
pub fn requested_action_status(session: &AuthenticationSession) -> Option<ActionStatus> {
    session.request.action.as_ref().map(|_| {
        match session.notes.get(note::ACTION_STATUS).map(String::as_str) {
            Some(action_status::SUCCESS) => ActionStatus::Success,
            Some(action_status::CANCELLED) => ActionStatus::Cancelled,
            _ => ActionStatus::Error,
        }
    })
}

/// Whether the page `session` shows is that of the action its client asked for, which the
/// user may cancel.
pub fn requested_action_shown(session: &AuthenticationSession) -> bool {
    session.request.action.as_ref().is_some_and(|requested| {
        session.notes.get(note::REQUIRED_ACTION) == Some(&requested.alias.to_string())
    })
}

fn showing(
    session: AuthenticationSession,
    alias: &Alias,
    notes: StringMap,
    secret_notes: SecretMap,
) -> AuthenticationSession {
    AuthenticationSession {
        notes: session
            .notes
            .into_iter()
            .chain(notes)
            .chain([(note::REQUIRED_ACTION.to_owned(), alias.to_string())])
            .collect(),
        secret_notes: session
            .secret_notes
            .into_iter()
            .chain(secret_notes)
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
