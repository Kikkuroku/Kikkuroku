//! What running the required actions keeps on the authentication session.

use kc_model::vocabulary::action_status;
use kc_model::{ActionStatus, Alias, AuthenticationSession, SecretMap, StringMap, User};

use crate::engine::FlowContext;
use crate::error::AuthResult;
use crate::vocabulary::note;

/// Drops `alias` from the user's and the session's pending actions; the user is read again, as
/// the action may have changed it.
pub(super) async fn completed(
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
pub(super) fn without_action(
    session: AuthenticationSession,
    alias: &Alias,
) -> AuthenticationSession {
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

pub(super) fn with_notes<'a>(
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

pub(super) fn with_status(
    session: AuthenticationSession,
    status: ActionStatus,
) -> AuthenticationSession {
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

pub(super) fn showing(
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
