use crate::common::{Fixture, Jar};
use kc_authn::vocabulary::field;
use kc_authn::{Failure, Form};
use kc_login::Outcome;
use kc_model::vocabulary::authenticator as auth;
use kc_model::{
    Alias, AuthenticationFlow, AuthenticationFlowId, FlowKind, FlowStep, FlowStepId, ProviderId,
    Realm, Requirement, User,
};
use kc_storage::Store;

const CLIENT: &str = "spa";

/// A browser flow that only asks who logs in, so no step checks whether the user is enabled;
/// the user is disabled.
async fn names_only() -> Fixture {
    let f = Fixture::new().await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let realm = f.realm.context();
    let flow = tx
        .authentication_flows()
        .create(
            AuthenticationFlow::new(
                AuthenticationFlowId::generate(),
                realm,
                Alias::parse("names-only").unwrap(),
                FlowKind::User,
            )
            .with_steps([FlowStep::authenticator(
                FlowStepId::generate(),
                Requirement::Required,
                ProviderId::parse(auth::USERNAME_FORM).unwrap(),
            )]),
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
    tx.users()
        .update(User {
            enabled: false,
            ..f.user.clone()
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    f
}

#[tokio::test]
async fn disabled_users_are_not_signed_in_whatever_the_flow() {
    let f = names_only().await;
    let started = f.authorize(&Jar::default(), CLIENT, &[]).await;
    let jar = Jar::default().absorb(&started);
    let username = Form::new([(field::USERNAME.to_owned(), f.user.username.to_string())]);
    let answered = f.submit(&jar, &started, username).await;
    assert!(
        matches!(answered.outcome, Outcome::Failed(Failure::UserDisabled)),
        "{:?}",
        answered.outcome
    );
}
