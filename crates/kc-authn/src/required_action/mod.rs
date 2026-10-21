mod password;
mod terms;
mod totp;

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use kc_model::vocabulary::required_action;
use kc_model::{Alias, AuthenticationSession, ProviderId, RequiredAction, StringMap, User};

pub use self::password::UpdatePassword;
pub use self::terms::TermsAndConditions;
pub use self::totp::ConfigureTotp;
use crate::engine::FlowContext;
use crate::error::AuthResult;
use crate::form::Form;
use crate::outcome::{Failure, Page};
use crate::vocabulary::note;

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
    /// Show the page; `notes` are kept on the authentication session until the answer.
    Challenge {
        page: Page,
        notes: StringMap,
    },
    /// The user declined; the login cannot complete.
    Refused(Failure),
}

impl ActionOutcome {
    pub fn page(page: Page) -> Self {
        Self::Challenge {
            page,
            notes: StringMap::new(),
        }
    }
}

/// Something the user has to do before the login completes.
#[async_trait]
pub trait RequiredActionProvider: Send + Sync {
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
    #[expect(clippy::missing_panics_doc, reason = "built-in provider ids are valid")]
    pub fn built_in() -> Self {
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
    }

    #[must_use]
    pub fn with(self, id: ProviderId, provider: Arc<dyn RequiredActionProvider>) -> Self {
        Self {
            providers: self.providers.into_iter().chain([(id, provider)]).collect(),
        }
    }

    /// Runs the actions pending for `user` (their own and those the flow added), enabled in the
    /// realm and known here; `answer` answers the page of the action the session shows.
    pub async fn run(
        &self,
        ctx: FlowContext<'_>,
        session: AuthenticationSession,
        user: User,
        answer: Option<Form>,
    ) -> AuthResult<ActionsResult> {
        let defined = ctx.tx.required_actions().list(ctx.realm.context()).await?;
        self.next(ctx, defined, session, user, answer).await
    }

    fn next<'a>(
        &'a self,
        ctx: FlowContext<'a>,
        defined: Vec<RequiredAction>,
        session: AuthenticationSession,
        user: User,
        answer: Option<Form>,
    ) -> BoxFuture<'a, AuthResult<ActionsResult>> {
        Box::pin(async move {
            let pending = defined
                .iter()
                .filter(|action| action.enabled)
                .filter(|action| {
                    user.required_actions.contains(&action.alias)
                        || session.required_actions.contains(&action.alias)
                })
                .filter_map(|action| {
                    self.providers
                        .get(&action.provider)
                        .map(|provider| (action, provider))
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
                    self.next(ctx, defined, session, user, None).await
                }
                ActionOutcome::Challenge { page, notes } => Ok(ActionsResult::Challenge {
                    session: showing(session, &action.alias, notes),
                    page,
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
