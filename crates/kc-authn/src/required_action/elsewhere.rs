//! Signing out everywhere else once a way to sign in changed, when the user asks for it
//! (`logout-sessions`).

use kc_model::{SessionKind, UserSession, UserSessionId};

use super::{ActionContext, ActionEvent, ActionOutcome};
use crate::error::AuthResult;
use crate::form::Form;
use crate::vocabulary::field;

/// `event` completing the action, ending the user's other online sessions when `form` asks.
pub(super) async fn signed_out_elsewhere(
    ctx: &ActionContext<'_>,
    form: &Form,
    event: ActionEvent,
) -> AuthResult<ActionOutcome> {
    if form.get(field::LOGOUT_SESSIONS) != Some(field::CHECKED) {
        return Ok(ActionOutcome::CompletedWith(event));
    }
    let sessions = ctx
        .flow
        .tx
        .user_sessions()
        .list_for_user(ctx.flow.realm.context(), ctx.user.id, ctx.flow.request.now)
        .await?;
    Ok(ActionOutcome::CompletedEnding {
        event,
        sessions: others(&sessions, ctx.flow.request.sso.as_ref()),
    })
}

/// The online sessions of `sessions` but the one the browser signs in with.
fn others(sessions: &[UserSession], current: Option<&UserSession>) -> Vec<UserSessionId> {
    sessions
        .iter()
        .filter(|session| session.kind == SessionKind::Online)
        .filter(|session| current.is_none_or(|current| current.id != session.id))
        .map(|session| session.id)
        .collect()
}

#[cfg(test)]
mod tests {
    use chrono::{TimeDelta, Utc};
    use kc_model::{RealmId, TenantContext, TenantId, UserId};

    use super::*;

    #[test]
    fn the_browser_s_session_and_offline_ones_stay() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let user = UserId::generate();
        let now = Utc::now();
        let session = |kind| {
            UserSession::new(
                UserSessionId::generate(),
                realm,
                user,
                kind,
                now,
                now + TimeDelta::hours(1),
            )
        };
        let (browser, other, offline) = (
            session(SessionKind::Online),
            session(SessionKind::Online),
            session(SessionKind::Offline),
        );
        let all = [browser.clone(), other.clone(), offline];
        assert_eq!(others(&all, Some(&browser)), [other.id]);
        assert_eq!(others(&all, None), [browser.id, other.id]);
    }
}
