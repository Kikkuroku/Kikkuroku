use std::num::NonZeroU32;

use crate::common::{BAD_VALUE, Fixture, checked_remotely, remote};
use kc_authn::vocabulary::{field, message};
use kc_authn::{FlowResult, Form, FormError, Message, Page, Run};
use kc_core::{FieldErrorKind, PolicyViolation};
use kc_crypto::HashVerifiers;
use kc_model::realm::PasswordPolicy;
use kc_model::vocabulary::{attribute, authenticator};
use kc_model::{
    AuthenticationFlow, CredentialData, FlowStep, Quotas, Realm, Requirement, StepAction, SubFlow,
};
use kc_storage::Store;

const PASSWORD: &str = "Registered-Secret-7";

/// The fixture running the realm's registration flow.
async fn registration(change: impl FnOnce(Realm) -> Realm) -> Fixture {
    let f = Fixture::new(change).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let flow = tx
        .authentication_flows()
        .get(f.realm.context(), f.realm.flows.registration.unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.rollback().await.unwrap();
    Fixture { flow, ..f }
}

fn form(fields: &[(&str, &str)]) -> Form {
    Form::new(
        fields
            .iter()
            .map(|&(name, value)| (name.to_owned(), value.to_owned())),
    )
}

fn john(username: &str, email: &str, password: &str, confirm: &str) -> Form {
    form(&[
        (attribute::USERNAME, username),
        (attribute::EMAIL, email),
        (attribute::FIRST_NAME, "John"),
        (attribute::LAST_NAME, "Doe"),
        (field::PASSWORD, password),
        (field::PASSWORD_CONFIRM, confirm),
    ])
}

fn problems(run: &Run) -> Vec<(String, String)> {
    let Run {
        result: FlowResult::Challenge(Page::Register { errors, .. }),
        ..
    } = run
    else {
        panic!("the registration form was expected, got {:?}", run.result)
    };
    errors
        .iter()
        .map(|error| {
            let problem = match error {
                FormError::Attribute(error) => format!("{:?}", error.kind()),
                FormError::Field { message, .. } => message.key().to_owned(),
                FormError::Policy { violation, .. } => format!("{violation:?}"),
                other => format!("{other:?}"),
            };
            (error.field().to_owned(), problem)
        })
        .collect()
}

fn pair(field: &str, problem: &str) -> (String, String) {
    (field.to_owned(), problem.to_owned())
}

#[tokio::test]
async fn the_form_shows_the_profile_and_reports_every_problem_at_once() {
    let f = registration(|realm| realm).await;
    f.user(false).await;
    let shown = f.run(f.session(&[]), None, None).await;
    let FlowResult::Challenge(Page::Register {
        attributes,
        terms: false,
        human_check: None,
        errors,
    }) = &shown.result
    else {
        panic!("the registration form was expected, got {:?}", shown.result)
    };
    assert_eq!(errors.as_slice(), []);
    let names: Vec<_> = attributes.iter().map(|field| field.name.as_str()).collect();
    assert_eq!(
        names,
        [
            attribute::USERNAME,
            attribute::EMAIL,
            attribute::FIRST_NAME,
            attribute::LAST_NAME
        ]
    );

    let invalid = f
        .run(
            shown.session,
            Some(john("john", "not-an-address", "", "")),
            None,
        )
        .await;
    assert_eq!(
        problems(&invalid),
        [
            pair(attribute::EMAIL, "Email"),
            pair(field::PASSWORD, Message::MissingPassword.key()),
        ]
    );

    let taken = f
        .run(
            invalid.session,
            Some(john("jane", FREE_EMAIL, PASSWORD, "other")),
            None,
        )
        .await;
    assert_eq!(
        problems(&taken),
        [
            pair(
                attribute::USERNAME,
                &format!("{:?}", FieldErrorKind::AlreadyInUse)
            ),
            pair(field::PASSWORD_CONFIRM, Message::PasswordMismatch.key()),
        ]
    );
}

#[tokio::test]
async fn accepted_forms_create_the_user_with_their_password() {
    let f = registration(|realm| realm).await;
    let shown = f.run(f.session(&[]), None, None).await;
    let done = f
        .run(
            shown.session,
            Some(john("john", "John@Example.com", PASSWORD, PASSWORD)),
            None,
        )
        .await;
    let FlowResult::Authenticated(user) = done.result else {
        panic!("the registration should succeed, got {:?}", done.result)
    };
    assert_eq!(user.username.as_str(), "john");
    assert_eq!(
        user.email_address().map(kc_model::Email::as_str),
        Some("john@example.com")
    );
    assert!(!user.email.as_ref().unwrap().verified);
    assert_eq!(user.first_name.as_deref(), Some("John"));
    assert_eq!(done.session.user_id, Some(user.id));

    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let hash = tx
        .credentials()
        .list_for_user(f.realm.context(), user.id)
        .await
        .unwrap()
        .into_iter()
        .find_map(|credential| match credential.data {
            CredentialData::Password(hash) => Some(hash),
            _ => None,
        })
        .unwrap();
    assert!(HashVerifiers::built_in().verify(&hash, PASSWORD));
}

#[tokio::test]
async fn registrations_stop_at_the_tenant_s_user_quota() {
    let f = registration(|realm| realm).await;
    f.user(false).await;
    let f = Fixture {
        quotas: Quotas {
            users: Some(1),
            ..Quotas::default()
        },
        ..f
    };
    let shown = f.run(f.session(&[]), None, None).await;
    let refused = f
        .run(
            shown.session,
            Some(john("john", FREE_EMAIL, PASSWORD, PASSWORD)),
            None,
        )
        .await;
    assert_eq!(
        problems(&refused),
        [pair(
            attribute::USERNAME,
            Message::RegistrationNotAllowed.key()
        )]
    );
}

#[tokio::test]
async fn passwords_follow_the_policy() {
    let f = registration(|realm| Realm {
        credentials: kc_model::realm::CredentialPolicies {
            password: PasswordPolicy {
                min_length: NonZeroU32::new(30),
                not_username: true,
                ..PasswordPolicy::default()
            },
            ..realm.credentials
        },
        ..realm
    })
    .await;
    let shown = f.run(f.session(&[]), None, None).await;
    let password = "john-short";
    let rejected = f
        .run(
            shown.session,
            Some(john("john", "john@example.com", password, password)),
            None,
        )
        .await;
    assert_eq!(
        problems(&rejected),
        [
            pair(
                field::PASSWORD,
                &format!("{:?}", PolicyViolation::TooShort { min: 30 })
            ),
            pair(
                field::PASSWORD,
                &format!("{:?}", PolicyViolation::ContainsUsername)
            ),
        ]
    );
}

const JOHN: &str = "john";
const JOHN_EMAIL: &str = "john@example.com";
/// An address no user has.
const FREE_EMAIL: &str = "jane@elsewhere.example";
const FIRST_NAME: &str = "John";
const LAST_NAME: &str = "Doe";

/// The registration flow with its terms and conditions step required.
fn with_terms(flow: AuthenticationFlow) -> AuthenticationFlow {
    AuthenticationFlow {
        steps: flow.steps.into_iter().map(terms_required).collect(),
        ..flow
    }
}

fn terms_required(step: FlowStep) -> FlowStep {
    match step.action {
        StepAction::Authenticator { ref provider, .. }
            if provider.as_str() == authenticator::REGISTRATION_TERMS_AND_CONDITIONS =>
        {
            FlowStep {
                requirement: Requirement::Required,
                ..step
            }
        }
        StepAction::SubFlow(sub_flow) => FlowStep {
            action: StepAction::SubFlow(SubFlow {
                steps: sub_flow.steps.into_iter().map(terms_required).collect(),
                ..sub_flow
            }),
            ..step
        },
        StepAction::Authenticator { .. } => step,
    }
}

#[tokio::test]
async fn registrations_need_the_terms_accepted_when_the_flow_asks() {
    let f = registration(|realm| realm).await;
    let f = Fixture {
        flow: with_terms(f.flow.clone()),
        ..f
    };
    let shown = f.run(f.session(&[]), None, None).await;
    assert!(matches!(
        shown.result,
        FlowResult::Challenge(Page::Register { terms: true, .. })
    ));
    let declined = f
        .run(
            shown.session,
            Some(john(JOHN, JOHN_EMAIL, PASSWORD, PASSWORD)),
            None,
        )
        .await;
    assert_eq!(
        problems(&declined),
        [pair(field::TERMS_ACCEPTED, message::TERMS_REQUIRED)]
    );
    let accepted = form(&[
        (attribute::USERNAME, JOHN),
        (attribute::EMAIL, JOHN_EMAIL),
        (attribute::FIRST_NAME, FIRST_NAME),
        (attribute::LAST_NAME, LAST_NAME),
        (field::PASSWORD, PASSWORD),
        (field::PASSWORD_CONFIRM, PASSWORD),
        (field::TERMS_ACCEPTED, field::CHECKED),
    ]);
    let registered = f.run(declined.session, Some(accepted), None).await;
    assert!(
        matches!(&registered.result, FlowResult::Authenticated(user) if user.username.as_str() == JOHN),
        "{:?}",
        registered.result
    );
}

#[tokio::test]
async fn awaited_validators_check_the_registration_form() {
    let f = registration(|realm| checked_remotely(realm, attribute::LAST_NAME))
        .await
        .with_validators(remote());
    let shown = f.run(f.session(&[]), None, None).await;
    let refused = f
        .run(
            shown.session,
            Some(form(&[
                (attribute::USERNAME, "john"),
                (attribute::EMAIL, "john@example.com"),
                (attribute::FIRST_NAME, "John"),
                (attribute::LAST_NAME, "Abadi"),
                (field::PASSWORD, PASSWORD),
                (field::PASSWORD_CONFIRM, PASSWORD),
            ])),
            None,
        )
        .await;
    assert!(
        problems(&refused)
            .iter()
            .any(|(field, problem)| field == attribute::LAST_NAME && problem.contains(BAD_VALUE)),
        "{:?}",
        problems(&refused)
    );
    let done = f
        .run(
            refused.session,
            Some(john("john", "john@example.com", PASSWORD, PASSWORD)),
            None,
        )
        .await;
    assert!(
        matches!(done.result, FlowResult::Authenticated(_)),
        "{:?}",
        done.result
    );
}
