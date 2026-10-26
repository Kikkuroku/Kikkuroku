use crate::common::Fixture;
use chrono::Utc;
use kc_authn::level::Standing;
use kc_authn::vocabulary::event_detail;
use kc_authn::{ActionsResult, ActionsRun, Form, FormError, Page};
use kc_core::FieldErrorKind;
use kc_model::vocabulary::{attribute, required_action};
use kc_model::{AuthenticationSession, Email, EventKind, User, UserId};
use kc_storage::Store;

const FIRST_NAME: &str = "Jane";
const LAST_NAME: &str = "Doe";
const OLD_EMAIL: &str = "jane@old.example";
const NEW_EMAIL: &str = "jane@new.example";
const OTHER_USER: &str = "max";
const OTHER_EMAIL: &str = "max@corp.example";

fn updating(f: &Fixture) -> AuthenticationSession {
    AuthenticationSession {
        required_actions: [required_action::UPDATE_PROFILE.parse().unwrap()].into(),
        ..f.session(&[])
    }
}

fn profile(email: &str, first_name: &str, last_name: &str) -> Form {
    Form::new([
        (attribute::EMAIL.to_owned(), email.to_owned()),
        (attribute::FIRST_NAME.to_owned(), first_name.to_owned()),
        (attribute::LAST_NAME.to_owned(), last_name.to_owned()),
    ])
}

async fn run(
    f: &Fixture,
    session: AuthenticationSession,
    user: &User,
    answer: Option<Form>,
) -> ActionsRun {
    f.actions_run(
        session,
        user.clone(),
        answer,
        Utc::now(),
        &Standing::default(),
    )
    .await
}

fn shown(
    run: ActionsRun,
) -> (
    AuthenticationSession,
    Vec<kc_authn::FormField>,
    Vec<FormError>,
) {
    match run.result {
        ActionsResult::Challenge {
            session,
            page: Page::UpdateProfile { attributes, errors },
            ..
        } => (session, attributes, errors),
        other => panic!("the profile page was expected, got {other:?}"),
    }
}

/// `jane` with a verified e-mail address and a first name, but no last name.
async fn jane(f: &Fixture) -> User {
    let user = f.user(false).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let user = tx
        .users()
        .update(User {
            first_name: Some(FIRST_NAME.to_owned()),
            last_name: None,
            ..user.with_email(Email::parse(OLD_EMAIL).unwrap(), true)
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    user
}

#[tokio::test]
async fn users_complete_their_profile_and_a_changed_email_is_no_longer_verified() {
    let f = Fixture::new(|realm| realm).await;
    let user = jane(&f).await;

    let (session, fields, errors) = shown(run(&f, updating(&f), &user, None).await);
    assert_eq!(errors, Vec::new());
    let value = |name: &str| {
        fields
            .iter()
            .find(|field| field.name == name)
            .and_then(|field| field.value.clone())
    };
    assert_eq!(value(attribute::EMAIL).as_deref(), Some(OLD_EMAIL));
    assert_eq!(value(attribute::FIRST_NAME).as_deref(), Some(FIRST_NAME));
    assert_eq!(value(attribute::LAST_NAME), None);

    let missing = run(
        &f,
        session.clone(),
        &user,
        Some(profile(OLD_EMAIL, FIRST_NAME, "")),
    )
    .await;
    let (session, _, errors) = shown(missing);
    assert!(
        errors.iter().any(|error| matches!(
            error,
            FormError::Attribute(error) if error.attribute() == attribute::LAST_NAME
        )),
        "{errors:?}"
    );

    let done = run(
        &f,
        session,
        &user,
        Some(profile(NEW_EMAIL, FIRST_NAME, LAST_NAME)),
    )
    .await;
    let ActionsResult::Done { user: updated, .. } = &done.result else {
        panic!(
            "the actions were expected to be done, got {:?}",
            done.result
        );
    };
    assert_eq!(updated.last_name.as_deref(), Some(LAST_NAME));
    assert_eq!(updated.email_address().map(Email::as_str), Some(NEW_EMAIL));
    assert!(!updated.email.as_ref().unwrap().verified);
    assert!(
        !updated
            .required_actions
            .contains(required_action::UPDATE_PROFILE)
    );
    let [event] = done.events.as_slice() else {
        panic!("one event was expected, got {:?}", done.events);
    };
    assert_eq!(event.kind, EventKind::UpdateProfile);
    let updated_attributes = &event.details[event_detail::UPDATED_ATTRIBUTES];
    assert!(updated_attributes.contains(attribute::EMAIL));
    assert!(updated_attributes.contains(attribute::LAST_NAME));
    assert!(!updated_attributes.contains(attribute::FIRST_NAME));
}

#[tokio::test]
async fn addresses_other_users_have_are_refused() {
    let f = Fixture::new(|realm| realm).await;
    let user = jane(&f).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.users()
        .create(
            User::new(
                UserId::generate(),
                f.realm.context(),
                OTHER_USER.parse().unwrap(),
                Utc::now(),
            )
            .with_email(Email::parse(OTHER_EMAIL).unwrap(), true),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let (session, _, _) = shown(run(&f, updating(&f), &user, None).await);
    let (_, _, errors) = shown(
        run(
            &f,
            session,
            &user,
            Some(profile(OTHER_EMAIL, FIRST_NAME, LAST_NAME)),
        )
        .await,
    );
    assert!(
        errors.iter().any(|error| matches!(
            error,
            FormError::Attribute(error)
                if error.attribute() == attribute::EMAIL
                    && error.kind() == &FieldErrorKind::AlreadyInUse
        )),
        "{errors:?}"
    );
}
