use kc_model::{
    ClientSession, Impersonation, RealmContext, SessionKind, Timestamp, User, UserSession,
    UserSessionId,
};

use crate::error::OAuthResult;
use crate::grant::GrantContext;
use crate::scope::GrantedScopes;
use crate::vocabulary::impersonation_note;

/// Starts `actor`'s impersonation of `target` in a new session with the client's part in it,
/// ending the previous one.
pub(super) async fn start(
    ctx: &GrantContext<'_>,
    actor: &User,
    actor_session: &UserSession,
    target: &User,
    granted: &GrantedScopes,
) -> OAuthResult<UserSession> {
    let now = ctx.issuer.now;
    end_previous(ctx, actor_session).await?;
    let session = ctx
        .tx
        .user_sessions()
        .create(acting_session(
            UserSessionId::generate(),
            ctx.realm.context(),
            (actor, actor_session),
            target,
            now,
        ))
        .await?;
    ctx.tx
        .client_sessions()
        .put(ClientSession {
            scopes: granted.ids(),
            ..ClientSession::new(&session, ctx.client.id, now, session.expires_at)
        })
        .await?;
    ctx.tx
        .user_sessions()
        .update(actor_session.clone().with_impersonating(Some(session.id)))
        .await?;
    Ok(session)
}

/// Ends the actor's impersonation, if any; the actor's session as it then is.
pub(super) async fn stop(
    ctx: &GrantContext<'_>,
    actor_session: &UserSession,
) -> OAuthResult<UserSession> {
    if !end_previous(ctx, actor_session).await? {
        return Ok(actor_session.clone());
    }
    Ok(ctx
        .tx
        .user_sessions()
        .update(actor_session.clone().with_impersonating(None))
        .await?)
}

/// Deletes the session the actor acts in; whether there was one.
async fn end_previous(ctx: &GrantContext<'_>, actor_session: &UserSession) -> OAuthResult<bool> {
    let Some(previous) = actor_session.impersonating else {
        return Ok(false);
    };
    ctx.tx
        .user_sessions()
        .delete(ctx.realm.context(), previous)
        .await?;
    Ok(true)
}

/// The session `actor` acts as `target` in: it ends with the actor's session and notes who acts.
fn acting_session(
    id: UserSessionId,
    realm: RealmContext,
    (actor, actor_session): (&User, &UserSession),
    target: &User,
    now: Timestamp,
) -> UserSession {
    UserSession::new(
        id,
        realm,
        target.id,
        SessionKind::Online,
        now,
        actor_session.expires_at,
    )
    .with_impersonated_by(Impersonation {
        actor: actor.id,
        actor_session: actor_session.id,
    })
    .with_notes([
        (
            impersonation_note::IMPERSONATOR_ID.to_owned(),
            actor.id.to_string(),
        ),
        (
            impersonation_note::IMPERSONATOR_USERNAME.to_owned(),
            actor.username.to_string(),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use chrono::{TimeDelta, Utc};
    use kc_model::{RealmId, StringMap, TenantContext, TenantId, UserId};

    use super::*;

    const JANE: &str = "jane";
    const BOB: &str = "bob";

    #[test]
    fn acting_sessions_belong_to_the_target_and_end_with_the_actors() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let start = Utc::now();
        let user = |name: &str| User::new(UserId::generate(), realm, name.parse().unwrap(), start);
        let (jane, bob) = (user(JANE), user(BOB));
        let actor_session = UserSession::new(
            UserSessionId::generate(),
            realm,
            jane.id,
            SessionKind::Online,
            start,
            start + TimeDelta::hours(1),
        );
        let now = start + TimeDelta::minutes(5);
        let id = UserSessionId::generate();

        let session = acting_session(id, realm, (&jane, &actor_session), &bob, now);

        assert_eq!((session.id, session.user_id), (id, bob.id));
        assert_eq!(session.kind, SessionKind::Online);
        assert_eq!(
            (session.started_at, session.expires_at),
            (now, actor_session.expires_at)
        );
        assert_eq!(
            session.impersonated_by,
            Some(Impersonation {
                actor: jane.id,
                actor_session: actor_session.id,
            })
        );
        assert_eq!(
            session.notes,
            StringMap::from([
                (
                    impersonation_note::IMPERSONATOR_ID.to_owned(),
                    jane.id.to_string()
                ),
                (
                    impersonation_note::IMPERSONATOR_USERNAME.to_owned(),
                    JANE.to_owned()
                ),
            ])
        );
    }
}
