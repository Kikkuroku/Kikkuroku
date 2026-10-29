use std::sync::Arc;

use kc_authn::{FlowResult, Message};
use kc_federation::testkit::{FakeFederation, settings};
use kc_federation::{FederatedUser, Federations};
use kc_model::vocabulary::{attribute, component};
use kc_model::{Component, ComponentId, User, UserOrigin};
use kc_storage::Store;

use crate::common::{Fixture, PASSWORD, credentials, login_message};

const PROVIDER: &str = "directory";

fn jane() -> FederatedUser {
    FederatedUser::new("jane-entry", "jane".parse().unwrap())
        .with_attribute(attribute::EMAIL, vec!["jane@example.org".to_owned()])
        .with_attribute(attribute::FIRST_NAME, vec!["Jane".to_owned()])
        .with_attribute(attribute::LAST_NAME, vec!["Doe".to_owned()])
}

/// The fixture with an LDAP provider in its realm, reached through `directory`.
async fn federated(directory: FakeFederation) -> (Fixture, Component) {
    let f = Fixture::new(|realm| realm).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let provider = tx
        .components()
        .create(Component::new(
            ComponentId::generate(),
            f.realm.context(),
            PROVIDER,
            settings(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (reaching(f, directory), provider)
}

fn reaching(f: Fixture, directory: FakeFederation) -> Fixture {
    Fixture {
        federations: Federations::default().with(component::LDAP, Arc::new(directory)),
        ..f
    }
}

async fn stored(f: &Fixture) -> Option<User> {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.users()
        .get_by_username(f.realm.context(), &"jane".parse().unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn users_of_a_provider_are_imported_at_login_and_checked_by_it() {
    let (f, provider) = federated(FakeFederation::default().with_user(jane(), PASSWORD)).await;

    let first = f.run(f.session(&[]), None, None).await;
    let wrong = f.run(first.session, Some(credentials("nope")), None).await;
    assert_eq!(login_message(&wrong), Some(Message::InvalidCredentials));
    let imported = stored(&f).await.unwrap();
    assert!(matches!(
        &imported.origin,
        UserOrigin::Federated(link) if link.provider == provider.id && link.external_id == "jane-entry"
    ));

    let done = f
        .run(wrong.session, Some(credentials(PASSWORD)), None)
        .await;
    assert_eq!(done.result, FlowResult::Authenticated(imported.clone()));
    assert_eq!(stored(&f).await.map(|user| user.id), Some(imported.id));
}

#[tokio::test]
async fn users_gone_from_their_provider_are_removed_at_login() {
    let (f, _) = federated(FakeFederation::default().with_user(jane(), PASSWORD)).await;
    let first = f.run(f.session(&[]), None, None).await;
    f.run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    assert!(stored(&f).await.is_some());

    let f = reaching(f, FakeFederation::default());
    let first = f.run(f.session(&[]), None, None).await;
    let refused = f
        .run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    assert_eq!(login_message(&refused), Some(Message::InvalidCredentials));
    assert!(stored(&f).await.is_none());
}

#[tokio::test]
async fn users_of_unreachable_providers_are_kept_but_refused() {
    let directory = FakeFederation::default().with_user(jane(), PASSWORD);
    let (f, _) = federated(directory.clone()).await;
    let first = f.run(f.session(&[]), None, None).await;
    f.run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    let imported = stored(&f).await.unwrap();

    let f = reaching(f, directory.unavailable(PROVIDER));
    let first = f.run(f.session(&[]), None, None).await;
    let refused = f
        .run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    assert_eq!(login_message(&refused), Some(Message::InvalidCredentials));
    assert_eq!(stored(&f).await, Some(imported));
}

#[tokio::test]
async fn users_their_provider_disables_are_refused() {
    let (f, _) =
        federated(FakeFederation::default().with_user(jane().with_enabled(false), PASSWORD)).await;
    let first = f.run(f.session(&[]), None, None).await;
    let refused = f
        .run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    assert_eq!(login_message(&refused), Some(Message::AccountDisabled));
    assert!(stored(&f).await.is_some_and(|user| !user.enabled));

    let f = reaching(
        f,
        FakeFederation::default().with_user(jane().with_enabled(true), PASSWORD),
    );
    let first = f.run(f.session(&[]), None, None).await;
    let done = f
        .run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    assert!(matches!(done.result, FlowResult::Authenticated(user) if user.enabled));
}
