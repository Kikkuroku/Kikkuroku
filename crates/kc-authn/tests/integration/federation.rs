use std::sync::Arc;

use kc_authn::vocabulary::field;
use kc_authn::{ActionsResult, FlowResult, Form, Message, Page};
use kc_federation::testkit::{FakeFederation, FakeWrite, settings};
use kc_federation::{FederatedUser, Federations, PasswordCheck};
use kc_model::vocabulary::{attribute, component, required_action};
use kc_model::{
    Alias, Component, ComponentId, FederationEditMode, LdapFederation, User, UserOrigin,
};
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
    federated_as(directory, FederationEditMode::ReadOnly).await
}

/// [`federated`] with a provider in `edit_mode`.
async fn federated_as(
    directory: FakeFederation,
    edit_mode: FederationEditMode,
) -> (Fixture, Component) {
    let f = Fixture::new(|realm| realm).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let provider = tx
        .components()
        .create(Component::new(
            ComponentId::generate(),
            f.realm.context(),
            PROVIDER,
            LdapFederation {
                edit_mode,
                ..settings()
            },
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

fn page(result: ActionsResult) -> Page {
    match result {
        ActionsResult::Challenge { page, .. } => page,
        other => panic!("a page was expected, got {other:?}"),
    }
}

#[tokio::test]
async fn federated_users_keep_their_providers_password_and_profile() {
    let (f, _) = federated(FakeFederation::default().with_user(jane(), PASSWORD)).await;
    let first = f.run(f.session(&[]), None, None).await;
    let done = f
        .run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    let FlowResult::Authenticated(user) = done.result else {
        panic!("the federated user signs in");
    };
    let action = |name: &str| Alias::parse(name).unwrap();

    let updating_password = f
        .save(User {
            required_actions: [action(required_action::UPDATE_PASSWORD)].into(),
            ..user.clone()
        })
        .await;
    let new_password = Form::new([
        (
            field::PASSWORD_NEW.to_owned(),
            "Another-Secret-42".to_owned(),
        ),
        (
            field::PASSWORD_CONFIRM.to_owned(),
            "Another-Secret-42".to_owned(),
        ),
    ]);
    for answer in [None, Some(new_password)] {
        assert!(matches!(
            page(
                f.actions(f.session(&[]), updating_password.clone(), answer)
                    .await
            ),
            Page::UpdatePassword {
                message: Some(Message::PasswordReadOnly),
                ..
            }
        ));
    }

    let updating_profile = f
        .save(User {
            required_actions: [action(required_action::UPDATE_PROFILE)].into(),
            ..user
        })
        .await;
    let renamed = Form::new([
        (attribute::EMAIL.to_owned(), "jane@example.org".to_owned()),
        (attribute::FIRST_NAME.to_owned(), "Janet".to_owned()),
        (attribute::LAST_NAME.to_owned(), "Doe".to_owned()),
    ]);
    let ActionsResult::Challenge { session, .. } = f
        .actions(f.session(&[]), updating_profile.clone(), None)
        .await
    else {
        panic!("the profile page was expected");
    };
    let ActionsResult::Done { user, .. } =
        f.actions(session, updating_profile, Some(renamed)).await
    else {
        panic!("the action completes");
    };
    assert_eq!(
        user.first_name.as_deref(),
        Some("Jane"),
        "the provider's first name stays"
    );
}

#[tokio::test]
async fn writable_providers_take_their_users_passwords_and_profiles() {
    let directory = FakeFederation::default().with_user(jane(), PASSWORD);
    let (f, _) = federated_as(directory.clone(), FederationEditMode::Writable).await;
    let first = f.run(f.session(&[]), None, None).await;
    let done = f
        .run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    let FlowResult::Authenticated(user) = done.result else {
        panic!("the federated user signs in");
    };
    let action = |name: &str| Alias::parse(name).unwrap();

    let updating_password = f
        .save(User {
            required_actions: [action(required_action::UPDATE_PASSWORD)].into(),
            ..user.clone()
        })
        .await;
    let new_password = Form::new([
        (
            field::PASSWORD_NEW.to_owned(),
            "Another-Secret-42".to_owned(),
        ),
        (
            field::PASSWORD_CONFIRM.to_owned(),
            "Another-Secret-42".to_owned(),
        ),
    ]);
    let ActionsResult::Challenge { session, .. } = f
        .actions(f.session(&[]), updating_password.clone(), None)
        .await
    else {
        panic!("the password page was expected");
    };
    let ActionsResult::Done { .. } = f
        .actions(session, updating_password, Some(new_password))
        .await
    else {
        panic!("the provider takes the password");
    };

    let updating_profile = f
        .save(User {
            required_actions: [action(required_action::UPDATE_PROFILE)].into(),
            ..user
        })
        .await;
    let renamed = Form::new([
        (attribute::EMAIL.to_owned(), "jane@example.org".to_owned()),
        (attribute::FIRST_NAME.to_owned(), "Jane".to_owned()),
        (attribute::LAST_NAME.to_owned(), "Roe".to_owned()),
    ]);
    let ActionsResult::Challenge { session, .. } = f
        .actions(f.session(&[]), updating_profile.clone(), None)
        .await
    else {
        panic!("the profile page was expected");
    };
    let ActionsResult::Done { user, .. } =
        f.actions(session, updating_profile, Some(renamed)).await
    else {
        panic!("the profile is stored");
    };
    assert_eq!(user.last_name.as_deref(), Some("Roe"));

    let writes = directory.writes();
    assert!(
        matches!(
            &writes[..],
            [
                FakeWrite::Password { password, .. },
                FakeWrite::Profile { user: changed, .. },
                FakeWrite::Profile { user: written, .. },
            ] if password == "Another-Secret-42"
                && changed.required_actions.is_empty()
                && written.last_name.as_deref() == Some("Roe")
        ),
        "{writes:?}"
    );
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    assert_eq!(
        tx.credentials()
            .list_for_user(f.realm.context(), user.id)
            .await
            .unwrap(),
        Vec::new(),
        "the realm keeps no password of its own"
    );
}

#[tokio::test]
async fn expired_provider_passwords_are_changed_where_the_provider_takes_them() {
    let expiring = |check| {
        FakeFederation::default()
            .with_user(jane(), PASSWORD)
            .answering("jane-entry", check)
    };
    let (f, _) = federated_as(
        expiring(PasswordCheck::Expired),
        FederationEditMode::Writable,
    )
    .await;
    let first = f.run(f.session(&[]), None, None).await;
    let done = f
        .run(first.session, Some(credentials(PASSWORD)), None)
        .await;
    let FlowResult::Authenticated(user) = done.result else {
        panic!("the user signs in to change their password");
    };
    assert!(
        user.required_actions
            .contains(&Alias::parse(required_action::UPDATE_PASSWORD).unwrap())
    );

    for (check, edit_mode, message) in [
        (
            PasswordCheck::Expired,
            FederationEditMode::ReadOnly,
            Message::InvalidCredentials,
        ),
        (
            PasswordCheck::Disabled,
            FederationEditMode::Writable,
            Message::AccountDisabled,
        ),
    ] {
        let (f, _) = federated_as(expiring(check), edit_mode).await;
        let first = f.run(f.session(&[]), None, None).await;
        let refused = f
            .run(first.session, Some(credentials(PASSWORD)), None)
            .await;
        assert_eq!(login_message(&refused), Some(message), "{check:?}");
    }
}
