use crate::common::{Fixture, checked_remotely, refused_remotely, remote};
use kc_authn::level::Standing;
use kc_authn::vocabulary::event_detail;
use kc_authn::{ActionsResult, ActionsRun, FieldGroup, FieldOption, Form, FormError, Page};
use kc_core::FieldErrorKind;
use kc_model::realm::{
    AttributeDefinition, AttributeGroup, InputHints, InputKind, UserProfileConfig, Validation,
};
use kc_model::vocabulary::{attribute, required_action};
use kc_model::{
    AuthenticationSession, Email, EventKind, Realm, StringMap, Timestamp, User, UserId,
};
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
        Timestamp::now(),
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
                Timestamp::now(),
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

const GENDER: &str = "gender";
const GENDER_DISPLAY: &str = "Gender";
const PERSONAL: &str = "personal";
const PERSONAL_HEADER: &str = "Personal details";
const FEMALE: &str = "f";
const FEMALE_LABEL: &str = "Female";
const MALE: &str = "m";

/// `realm` with an optional gender chosen from radio buttons in the `personal` group.
fn with_gender(realm: Realm) -> Realm {
    let gender = AttributeDefinition {
        group: Some(PERSONAL.to_owned()),
        input: InputHints {
            kind: InputKind::SelectRadioButtons,
            option_labels: [(FEMALE.to_owned(), FEMALE_LABEL.to_owned())].into(),
            ..InputHints::default()
        },
        ..AttributeDefinition::new(GENDER, GENDER_DISPLAY).validated_by([Validation::Options(
            vec![FEMALE.to_owned(), MALE.to_owned()],
        )])
    };
    Realm {
        user_profile: UserProfileConfig {
            attributes: realm
                .user_profile
                .attributes
                .iter()
                .cloned()
                .chain([gender])
                .collect(),
            groups: realm
                .user_profile
                .groups
                .iter()
                .cloned()
                .chain([AttributeGroup {
                    name: PERSONAL.to_owned(),
                    display_header: Some(PERSONAL_HEADER.to_owned()),
                    display_description: None,
                    annotations: StringMap::new(),
                }])
                .collect(),
            ..realm.user_profile.clone()
        },
        ..realm
    }
}

#[tokio::test]
async fn profile_pages_carry_input_kinds_options_and_groups() {
    let f = Fixture::new(with_gender).await;
    let user = f.user(false).await;
    let (_, fields, _) = shown(run(&f, updating(&f), &user, None).await);
    let gender = fields
        .iter()
        .find(|field| field.name == GENDER)
        .expect("the gender field");
    assert_eq!(gender.input.kind, InputKind::SelectRadioButtons);
    assert_eq!(
        gender.input.options,
        [
            FieldOption {
                value: FEMALE.to_owned(),
                label: Some(FEMALE_LABEL.to_owned()),
            },
            FieldOption {
                value: MALE.to_owned(),
                label: None,
            },
        ]
    );
    assert_eq!(
        gender.group,
        Some(FieldGroup {
            name: PERSONAL.to_owned(),
            header: Some(PERSONAL_HEADER.to_owned()),
            description: None,
        })
    );
    let email = fields
        .iter()
        .find(|field| field.name == attribute::EMAIL)
        .expect("the e-mail field");
    assert_eq!(email.input, kc_authn::FieldInput::default());
    assert_eq!(email.group, None);
}

#[tokio::test]
async fn awaited_validators_check_the_completed_profile() {
    let f = Fixture::new(|realm| checked_remotely(realm, attribute::LAST_NAME))
        .await
        .with_validators(remote());
    let user = jane(&f).await;
    let (session, _, _) = shown(run(&f, updating(&f), &user, None).await);
    let (session, _, errors) = shown(
        run(
            &f,
            session,
            &user,
            Some(profile(OLD_EMAIL, FIRST_NAME, "Abadi")),
        )
        .await,
    );
    assert!(
        refused_remotely(&errors, attribute::LAST_NAME),
        "{errors:?}"
    );
    let done = run(
        &f,
        session,
        &user,
        Some(profile(OLD_EMAIL, FIRST_NAME, LAST_NAME)),
    )
    .await;
    assert!(
        matches!(done.result, ActionsResult::Done { .. }),
        "{:?}",
        done.result
    );
}
