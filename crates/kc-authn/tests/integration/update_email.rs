use crate::common::{Fixture, checked_remotely, refused_remotely, remote};
use kc_authn::level::Standing;
use kc_authn::required_action::RESEND_COOLDOWN;
use kc_authn::vocabulary::{event_detail, note};
use kc_authn::{ActionsResult, ActionsRun, Form, FormError, Message, Notification, Page};
use kc_core::FieldErrorKind;
use kc_model::vocabulary::{attribute, required_action};
use kc_model::{
    AuthenticationSession, Email, EventKind, Realm, RequiredAction, TimeDelta, Timestamp, User,
    UserId,
};
use kc_storage::Store;

const OLD_EMAIL: &str = "jane@old.example";
const NEW_EMAIL: &str = "jane@new.example";
const THIRD_PARTY_EMAIL: &str = "victim@elsewhere.example";
const NOT_AN_EMAIL: &str = "not an address";
const OTHER_USER: &str = "max";
const OTHER_EMAIL: &str = "max@corp.example";

fn verifying(realm: Realm) -> Realm {
    Realm {
        login: kc_model::realm::LoginSettings {
            verify_email: true,
            ..realm.login
        },
        ..realm
    }
}

/// The fixture with `update-email` enabled, and `jane` with a verified address.
async fn setup(change: impl FnOnce(Realm) -> Realm) -> (Fixture, User) {
    let f = Fixture::new(change).await;
    let user = f.user(false).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let realm = f.realm.context();
    let action = tx
        .required_actions()
        .get_by_alias(realm, &required_action::UPDATE_EMAIL.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.required_actions()
        .update(RequiredAction {
            enabled: true,
            ..action
        })
        .await
        .unwrap();
    let user = tx
        .users()
        .update(user.with_email(Email::parse(OLD_EMAIL).unwrap(), true))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    (f, user)
}

fn updating(f: &Fixture) -> AuthenticationSession {
    AuthenticationSession {
        required_actions: [required_action::UPDATE_EMAIL.parse().unwrap()].into(),
        ..f.session(&[])
    }
}

fn address(email: &str) -> Form {
    Form::new([(attribute::EMAIL.to_owned(), email.to_owned())])
}

async fn run(
    f: &Fixture,
    session: AuthenticationSession,
    user: &User,
    answer: Option<Form>,
) -> ActionsRun {
    run_at(f, session, user, answer, Timestamp::now()).await
}

async fn run_at(
    f: &Fixture,
    session: AuthenticationSession,
    user: &User,
    answer: Option<Form>,
    now: Timestamp,
) -> ActionsRun {
    f.actions_run(session, user.clone(), answer, now, &Standing::default())
        .await
}

/// The session, the form's fields and errors, and the e-mails asked for, of the page shown.
fn shown(
    run: ActionsRun,
) -> (
    AuthenticationSession,
    Page,
    Vec<FormError>,
    Vec<Notification>,
) {
    match run.result {
        ActionsResult::Challenge {
            session,
            page,
            notifications,
        } => {
            let Page::UpdateEmail { errors, .. } = &page else {
                panic!("the update e-mail page was expected, got {page:?}")
            };
            let errors = errors.clone();
            (session, page, errors, notifications)
        }
        other => panic!("the update e-mail page was expected, got {other:?}"),
    }
}

#[tokio::test]
async fn without_verification_the_address_changes_at_once_unverified() {
    let (f, user) = setup(|realm| realm).await;
    let (session, page, ..) = shown(run(&f, updating(&f), &user, None).await);
    let Page::UpdateEmail { attributes, .. } = page else {
        unreachable!()
    };
    assert_eq!(
        attributes
            .iter()
            .map(|field| (field.name.as_str(), field.value.as_deref()))
            .collect::<Vec<_>>(),
        [(attribute::EMAIL, Some(OLD_EMAIL))],
        "only the address is asked for"
    );

    let done = run(&f, session, &user, Some(address(NEW_EMAIL))).await;
    let ActionsResult::Done { user: updated, .. } = &done.result else {
        panic!(
            "the actions were expected to be done, got {:?}",
            done.result
        )
    };
    assert_eq!(updated.email_address().map(Email::as_str), Some(NEW_EMAIL));
    assert!(!updated.email.as_ref().unwrap().verified);
    let [event] = done.events.as_slice() else {
        panic!("one event was expected, got {:?}", done.events)
    };
    assert_eq!(event.kind, EventKind::UpdateEmail);
    assert_eq!(event.details[event_detail::PREVIOUS_EMAIL], OLD_EMAIL);
    assert_eq!(event.details[event_detail::UPDATED_EMAIL], NEW_EMAIL);
}

#[tokio::test]
async fn invalid_and_taken_addresses_are_refused() {
    let (f, user) = setup(|realm| realm).await;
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
    let (session, ..) = shown(run(&f, updating(&f), &user, None).await);
    let refused = |kind: FieldErrorKind| {
        move |errors: &[FormError]| {
            errors.iter().any(|error| {
                matches!(
                    error,
                    FormError::Attribute(error)
                        if error.attribute() == attribute::EMAIL && error.kind() == &kind
                )
            })
        }
    };

    let (session, _, errors, _) = shown(run(&f, session, &user, Some(address(NOT_AN_EMAIL))).await);
    assert!(!errors.is_empty(), "a malformed address is refused");
    let (_, _, errors, _) = shown(run(&f, session, &user, Some(address(OTHER_EMAIL))).await);
    assert!(refused(FieldErrorKind::AlreadyInUse)(&errors), "{errors:?}");
}

#[tokio::test]
async fn with_verification_a_link_goes_to_the_new_address_first() {
    let (f, user) = setup(verifying).await;
    let (session, ..) = shown(run(&f, updating(&f), &user, None).await);
    let (session, page, _, notifications) =
        shown(run(&f, session, &user, Some(address(NEW_EMAIL))).await);
    let new = Email::parse(NEW_EMAIL).unwrap();
    assert!(matches!(
        page,
        Page::UpdateEmail { pending: Some(ref pending), .. } if *pending == new
    ));
    assert_eq!(
        notifications,
        [Notification::UpdateEmail {
            user: user.id,
            previous: Some(Email::parse(OLD_EMAIL).unwrap()),
            address: new.clone(),
        }]
    );
    assert_eq!(
        session
            .notes
            .get(note::UPDATE_EMAIL_PENDING)
            .map(String::as_str),
        Some(NEW_EMAIL)
    );
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let stored = tx
        .users()
        .get(f.realm.context(), user.id)
        .await
        .unwrap()
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(
        stored.email_address().map(Email::as_str),
        Some(OLD_EMAIL),
        "the address changes only once the link is opened"
    );

    let confirmed = stored.with_email(new, true);
    let done = run(&f, session, &confirmed, None).await;
    assert!(
        matches!(done.result, ActionsResult::Done { .. }),
        "once the link was opened the action is done: {:?}",
        done.result
    );
}

#[tokio::test]
async fn awaited_validators_check_the_new_address() {
    let (f, user) = setup(|realm| checked_remotely(realm, attribute::EMAIL)).await;
    let f = f.with_validators(remote());
    let (session, ..) = shown(run(&f, updating(&f), &user, None).await);
    let (session, _, errors, _) =
        shown(run(&f, session, &user, Some(address("bad@new.example"))).await);
    assert!(refused_remotely(&errors, attribute::EMAIL), "{errors:?}");
    let done = run(&f, session, &user, Some(address(NEW_EMAIL))).await;
    assert!(
        matches!(done.result, ActionsResult::Done { .. }),
        "{:?}",
        done.result
    );
}

#[tokio::test]
async fn links_go_out_once_per_cooldown_whatever_the_address_and_the_login() {
    let (f, user) = setup(verifying).await;
    let now = Timestamp::now();
    let (session, ..) = shown(run_at(&f, updating(&f), &user, None, now).await);
    let (session, _, _, sent) =
        shown(run_at(&f, session, &user, Some(address(NEW_EMAIL)), now).await);
    assert_eq!(sent.len(), 1);

    let (session, page, _, sent) =
        shown(run_at(&f, session, &user, Some(address(THIRD_PARTY_EMAIL)), now).await);
    assert_eq!(sent, [], "another address within the cooldown");
    let Page::UpdateEmail {
        pending, message, ..
    } = page
    else {
        unreachable!()
    };
    assert_eq!(message, Some(Message::ResendTooSoon));
    assert_eq!(
        pending,
        Some(Email::parse(NEW_EMAIL).unwrap()),
        "the link already sent stays the pending one"
    );

    let (another_login, ..) = shown(run_at(&f, updating(&f), &user, None, now).await);
    let (_, _, _, sent) = shown(
        run_at(
            &f,
            another_login,
            &user,
            Some(address(THIRD_PARTY_EMAIL)),
            now,
        )
        .await,
    );
    assert_eq!(sent, [], "another login of the user within the cooldown");

    let later = now + TimeDelta::try_from(RESEND_COOLDOWN).unwrap() + TimeDelta::seconds(1);
    let (_, _, _, sent) =
        shown(run_at(&f, session, &user, Some(address(THIRD_PARTY_EMAIL)), later).await);
    assert_eq!(sent.len(), 1, "after the cooldown");
}
