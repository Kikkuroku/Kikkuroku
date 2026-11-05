use kc_model::{RealmContext, Timestamp, UserId, UserSession};
use kc_storage::{StorageResult, TenantTransaction};

use crate::vocabulary::impersonation_note;

/// `session` as mappers read it, when that differs from what storage keeps: while its user
/// acts as someone else, it also notes whom, for as long as the session they act in lasts.
pub(crate) async fn as_mapped(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    session: &UserSession,
    now: Timestamp,
) -> StorageResult<Option<UserSession>> {
    let Some(acting) = session.impersonating else {
        return Ok(None);
    };
    Ok(tx
        .user_sessions()
        .get(realm, acting, now)
        .await?
        .filter(|acting| {
            acting
                .impersonated_by
                .is_some_and(|impersonation| impersonation.actor_session == session.id)
        })
        .map(|acting| noting_target(session, acting.user_id)))
}

fn noting_target(session: &UserSession, target: UserId) -> UserSession {
    session
        .clone()
        .with_notes([(impersonation_note::TARGET.to_owned(), target.to_string())])
}

#[cfg(test)]
mod tests {
    use chrono::{TimeDelta, Utc};
    use kc_model::{RealmId, SessionKind, TenantContext, TenantId, UserSessionId};

    use super::*;

    #[test]
    fn the_target_is_noted_by_id_beside_the_sessions_own_notes() {
        const NOTE: &str = "acr";
        const VALUE: &str = "1";
        let start = Utc::now();
        let session = UserSession::new(
            UserSessionId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            UserId::generate(),
            SessionKind::Online,
            start,
            start + TimeDelta::hours(1),
        )
        .with_notes([(NOTE.to_owned(), VALUE.to_owned())]);
        let target = UserId::generate();

        let noted = noting_target(&session, target);

        assert_eq!(
            noted.notes.get(impersonation_note::TARGET),
            Some(&target.to_string())
        );
        assert_eq!(noted.notes.get(NOTE).map(String::as_str), Some(VALUE));
    }
}
