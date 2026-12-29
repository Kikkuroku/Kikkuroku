//! Sessions someone else acts in: the links that start them in a browser, and whether whoever
//! acts in one still may.

mod link;

use kc_model::{
    Impersonation, RealmContext, Timestamp, UserId, UserSession, UserSessionId, Username,
};
use kc_storage::{StorageResult, TenantTransaction};

use crate::vocabulary::impersonation_note;

pub use self::link::{ImpersonationToken, Impersonator};

/// Whether the actor still acts in the session `acting`, as `tx`, of the tenant of the actor's
/// realm `home`, tells: their session lives and names it, and their account is enabled.
pub async fn acts(
    tx: &dyn TenantTransaction,
    home: RealmContext,
    impersonation: &Impersonation,
    acting: UserSessionId,
    now: Timestamp,
) -> StorageResult<bool> {
    let named = tx
        .user_sessions()
        .get(home, impersonation.actor_session, now)
        .await?
        .is_some_and(|actor| actor.impersonating == Some(acting));
    if !named {
        return Ok(false);
    }
    Ok(tx
        .users()
        .get(home, impersonation.actor)
        .await?
        .is_some_and(|actor| actor.enabled))
}

/// Whether `session` of `realm` is its user's own, or its actor still acts in it. An actor of
/// another tenant is out of `tx`'s reach and taken to: grants ask
/// [`AccountStatus::acts`](crate::grant::AccountStatus::acts).
pub async fn still_open(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    session: &UserSession,
    now: Timestamp,
) -> StorageResult<bool> {
    let Some(impersonation) = &session.impersonated_by else {
        return Ok(true);
    };
    let home = impersonation.realm_within(realm);
    if home.tenant() != realm.tenant() {
        return Ok(true);
    }
    acts(tx, home, impersonation, session.id, now).await
}

/// `session` with `impersonation` and the notes telling mappers who acts in it.
pub(crate) fn acted_in(
    session: UserSession,
    impersonation: Impersonation,
    username: &Username,
) -> UserSession {
    let notes = [
        (
            impersonation_note::IMPERSONATOR_ID.to_owned(),
            impersonation.actor.to_string(),
        ),
        (
            impersonation_note::IMPERSONATOR_USERNAME.to_owned(),
            username.to_string(),
        ),
    ];
    session
        .with_impersonated_by(impersonation)
        .with_notes(notes)
}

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
                .as_ref()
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
    use kc_model::{
        RealmId, SessionKind, TenantContext, TenantId, TimeDelta, Timestamp, UserSessionId,
    };

    use super::*;

    #[test]
    fn the_target_is_noted_by_id_beside_the_sessions_own_notes() {
        const NOTE: &str = "acr";
        const VALUE: &str = "1";
        let start = Timestamp::now();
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
