use crate::common::{Fixture, Jar, PASSWORD, query_value};
use kc_model::vocabulary::authenticator::{self as auth, config, session_limit};
use kc_model::{
    Alias, AuthenticationFlow, AuthenticationFlowId, FlowKind, FlowStep, FlowStepId, ProviderId,
    Realm, Requirement, SessionKind, StepAction, StringMap, TimeDelta, Timestamp, UserSession,
    UserSessionId,
};
use kc_oidc::vocabulary::param;
use kc_storage::Store;

const CLIENT: &str = "spa";
const FLOW: &str = "limited";
const LIMIT: &str = "1";

/// A browser flow that asks for the password, then keeps users to one session by ending their
/// oldest.
async fn limited_realm() -> Fixture {
    let f = Fixture::new().await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let realm = f.realm.context();
    let limits: StringMap = [
        (config::USER_REALM_LIMIT, LIMIT),
        (config::BEHAVIOR, session_limit::TERMINATE_OLDEST_SESSION),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .collect();
    let flow = tx
        .authentication_flows()
        .create(
            AuthenticationFlow::new(
                AuthenticationFlowId::generate(),
                realm,
                Alias::parse(FLOW).unwrap(),
                FlowKind::User,
            )
            .with_steps([
                FlowStep::authenticator(
                    FlowStepId::generate(),
                    Requirement::Required,
                    ProviderId::parse(auth::USERNAME_PASSWORD_FORM).unwrap(),
                ),
                FlowStep::new(
                    FlowStepId::generate(),
                    Requirement::Required,
                    StepAction::Authenticator {
                        provider: ProviderId::parse(auth::USER_SESSION_LIMITS).unwrap(),
                        config: Some(limits),
                    },
                ),
            ]),
        )
        .await
        .unwrap();
    let stored = tx.realms().get(realm).await.unwrap().unwrap();
    tx.realms()
        .update(Realm {
            flows: kc_model::realm::FlowBindings {
                browser: Some(flow.id),
                ..stored.flows.clone()
            },
            ..stored
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    f
}

async fn existing_session(f: &Fixture) -> UserSessionId {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let started = Timestamp::now() - TimeDelta::hours(1);
    let session = tx
        .user_sessions()
        .create(UserSession::new(
            UserSessionId::generate(),
            f.realm.context(),
            f.user.id,
            SessionKind::Online,
            started,
            started + TimeDelta::hours(8),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    session.id
}

#[tokio::test]
async fn logins_end_the_oldest_session_beyond_the_limit() {
    let f = limited_realm().await;
    let oldest = existing_session(&f).await;
    let started = f.authorize(&Jar::default(), CLIENT, &[]).await;
    let jar = Jar::default().absorb(&started);
    let done = f.answer(&jar, &started, PASSWORD).await;
    assert!(
        query_value(&done, param::CODE).is_some(),
        "{:?}",
        done.outcome
    );
    assert_eq!(
        done.logged_out
            .sessions
            .iter()
            .map(|session| session.id)
            .collect::<Vec<_>>(),
        [oldest],
        "the clients of the ended session are told after the commit"
    );
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let left = tx
        .user_sessions()
        .list_for_user(f.realm.context(), f.user.id, Timestamp::now())
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(left.len(), 1);
    assert_ne!(left[0].id, oldest, "only the new session is left");
}
