mod common;

use chrono::{TimeDelta, Utc};
use common::{Fixture, PASSWORD, configured, credentials, step};
use kc_authn::vocabulary::message;
use kc_authn::{Failure, FlowResult, Run};
use kc_model::Requirement::Required;
use kc_model::vocabulary::authenticator::{self as auth, config, session_limit};
use kc_model::{ClientSession, MessageKey, User, UserSession, UserSessionId};
use kc_storage::Store;

const LIMIT_TWO: &str = "2";
const LIMIT_ONE: &str = "1";

/// The username and password form, then the session limits with `limits`.
async fn limited(limits: &[(&str, &str)]) -> (Fixture, User) {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let f = f.with_flow(vec![
        step(auth::USERNAME_PASSWORD_FORM, Required),
        configured(auth::USER_SESSION_LIMITS, Required, limits),
    ]);
    (f, user)
}

/// `count` live sessions of `user`, started a minute apart, oldest first; the first `with_client`
/// of them include the fixture's client.
async fn sessions(f: &Fixture, user: &User, count: i64, with_client: i64) -> Vec<UserSession> {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let mut created = Vec::new();
    for minutes in 0..count {
        let session = UserSession {
            started_at: Utc::now() - TimeDelta::minutes(count - minutes),
            ..f.sso(user)
        };
        let session = tx.user_sessions().create(session).await.unwrap();
        if minutes < with_client {
            tx.client_sessions()
                .put(ClientSession::new(
                    &session,
                    f.client.id,
                    session.started_at,
                    session.expires_at,
                ))
                .await
                .unwrap();
        }
        created.push(session);
    }
    tx.commit().await.unwrap();
    created
}

async fn sign_in(f: &Fixture, sso: Option<UserSession>) -> Run {
    let first = f.run(f.session(&[]), None, sso.clone()).await;
    f.run(first.session, Some(credentials(PASSWORD)), sso).await
}

fn denied(run: &Run) -> bool {
    run.result
        == FlowResult::Failed(Failure::AccessDenied(Some(
            MessageKey::parse(message::SESSION_LIMIT_EXCEEDED).unwrap(),
        )))
}

fn ids(sessions: &[UserSession]) -> Vec<UserSessionId> {
    sessions.iter().map(|session| session.id).collect()
}

#[tokio::test]
async fn logins_beyond_the_realm_limit_are_denied() {
    let (f, user) = limited(&[(config::USER_REALM_LIMIT, LIMIT_TWO)]).await;
    sessions(&f, &user, 1, 0).await;
    let allowed = sign_in(&f, None).await;
    assert!(
        matches!(allowed.result, FlowResult::Authenticated(_)),
        "{:?}",
        allowed.result
    );
    sessions(&f, &user, 1, 0).await;
    assert!(denied(&sign_in(&f, None).await));
}

#[tokio::test]
async fn the_oldest_sessions_end_to_make_room() {
    let (f, user) = limited(&[
        (config::USER_REALM_LIMIT, LIMIT_TWO),
        (config::BEHAVIOR, session_limit::TERMINATE_OLDEST_SESSION),
    ])
    .await;
    let existing = sessions(&f, &user, 3, 0).await;
    let run = sign_in(&f, None).await;
    assert!(
        matches!(run.result, FlowResult::Authenticated(_)),
        "{:?}",
        run.result
    );
    assert_eq!(
        run.ending,
        ids(&existing[..2]),
        "two end, so that one stays"
    );
}

#[tokio::test]
async fn the_client_limit_counts_the_sessions_the_client_takes_part_in() {
    let (f, user) = limited(&[(config::USER_CLIENT_LIMIT, LIMIT_ONE)]).await;
    let existing = sessions(&f, &user, 2, 1).await;
    assert!(denied(&sign_in(&f, None).await));

    let reused = sign_in(&f, Some(existing[0].clone())).await;
    assert!(
        matches!(reused.result, FlowResult::Authenticated(_)),
        "a session the client takes part in already opens no new one: {:?}",
        reused.result
    );
}
