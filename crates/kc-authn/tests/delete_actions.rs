mod common;

use chrono::Utc;
use common::Fixture;
use kc_authn::level::{CredentialLevels, Standing};
use kc_authn::vocabulary::{event_detail, field};
use kc_authn::{ActionsResult, ActionsRun, Form, Message, Page, requested_action_status};
use kc_model::vocabulary::{account, required_action};
use kc_model::{
    ActionStatus, AuthenticationLevel, AuthenticationSession, AuthorizationRequest, Client,
    ClientId, Credential, CredentialKind, EventKind, RequestedAction, Role, RoleContainer, RoleId,
    RoleName, User,
};
use kc_storage::Store;

const UNKNOWN_CREDENTIAL: &str = "00000000-0000-4000-8000-000000000000";
const OTP_LEVEL: AuthenticationLevel = AuthenticationLevel::new(2);
fn requesting(f: &Fixture, alias: &str, parameter: Option<&str>) -> AuthenticationSession {
    let session = f.session(&[]);
    AuthenticationSession {
        request: AuthorizationRequest {
            action: Some(RequestedAction {
                alias: alias.parse().unwrap(),
                parameter: parameter.map(str::to_owned),
            }),
            ..session.request.clone()
        },
        ..session
    }
}

fn asking(f: &Fixture, alias: &str) -> AuthenticationSession {
    requesting(f, alias, None)
}

fn deleting(f: &Fixture, credential: &str) -> AuthenticationSession {
    requesting(f, required_action::DELETE_CREDENTIAL, Some(credential))
}

fn confirmed() -> Form {
    Form::new([(field::DELETE.to_owned(), field::DELETE_CONFIRM.to_owned())])
}

async fn credentials(f: &Fixture, user: &User) -> Vec<Credential> {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    tx.credentials()
        .list_for_user(f.realm.context(), user.id)
        .await
        .unwrap()
}

async fn credential(f: &Fixture, user: &User, kind: CredentialKind) -> Credential {
    credentials(f, user)
        .await
        .into_iter()
        .find(|credential| credential.kind() == kind)
        .unwrap()
}

async fn run(
    f: &Fixture,
    session: AuthenticationSession,
    user: &User,
    answer: Option<Form>,
    standing: &Standing,
) -> ActionsRun {
    f.actions_run(session, user.clone(), answer, Utc::now(), standing)
        .await
}

fn shown(run: ActionsRun) -> (AuthenticationSession, Page) {
    match run.result {
        ActionsResult::Challenge { session, page, .. } => (session, page),
        other => panic!("a page was expected, got {other:?}"),
    }
}

fn status(run: &ActionsRun) -> Option<ActionStatus> {
    match &run.result {
        ActionsResult::Done { session, .. } => requested_action_status(session),
        other => panic!("the actions were expected to be done, got {other:?}"),
    }
}

#[tokio::test]
async fn users_delete_the_credential_the_client_names_once_they_confirm() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(true).await;
    let otp = credential(&f, &user, CredentialKind::Otp).await;
    let standing = Standing::default();

    let (session, page) = shown(
        run(
            &f,
            deleting(&f, &otp.id.to_string()),
            &user,
            None,
            &standing,
        )
        .await,
    );
    assert_eq!(
        page,
        Page::DeleteCredential {
            kind: CredentialKind::Otp,
            label: None
        }
    );
    let unconfirmed =
        shown(run(&f, session.clone(), &user, Some(Form::default()), &standing).await);
    assert!(matches!(unconfirmed.1, Page::DeleteCredential { .. }));

    let done = run(&f, session, &user, Some(confirmed()), &standing).await;
    assert_eq!(status(&done), Some(ActionStatus::Success));
    let [event] = done.events.as_slice() else {
        panic!("one event was expected, got {:?}", done.events);
    };
    assert_eq!(event.kind, EventKind::RemoveCredential);
    assert_eq!(
        event
            .details
            .get(event_detail::CREDENTIAL_TYPE)
            .map(String::as_str),
        Some(CredentialKind::Otp.as_str())
    );
    assert_eq!(
        event.details.get(event_detail::CREDENTIAL_ID),
        Some(&otp.id.to_string())
    );
    assert!(
        credentials(&f, &user)
            .await
            .iter()
            .all(|credential| credential.id != otp.id)
    );
}

#[tokio::test]
async fn passwords_foreign_and_unknown_credentials_stay() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(true).await;
    let password = credential(&f, &user, CredentialKind::Password).await;
    let standing = Standing::default();
    let other = User {
        id: kc_model::UserId::generate(),
        ..user.clone()
    };
    let otp = credential(&f, &user, CredentialKind::Otp).await;

    for (session, asker) in [
        (deleting(&f, &password.id.to_string()), &user),
        (deleting(&f, UNKNOWN_CREDENTIAL), &user),
        (deleting(&f, &otp.id.to_string()), &other),
        (asking(&f, required_action::DELETE_CREDENTIAL), &user),
    ] {
        let done = run(&f, session, asker, None, &standing).await;
        assert_eq!(status(&done), Some(ActionStatus::Error));
        assert_eq!(done.events, Vec::new());
    }
    assert_eq!(credentials(&f, &user).await.len(), 2);
}

#[tokio::test]
async fn credentials_need_the_level_the_flow_checks_them_at() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(true).await;
    let otp = credential(&f, &user, CredentialKind::Otp).await;
    let plain = Standing {
        reached: AuthenticationLevel::AUTHENTICATED,
        credentials: CredentialLevels::of(&f.flow, f.engine.registry()).unwrap(),
    };
    assert_eq!(plain.credentials.level(CredentialKind::Otp), None);
    assert!(plain.covers(CredentialKind::Otp));

    let step_up = levels::step_up(&f);
    assert_eq!(
        step_up.level(CredentialKind::Password),
        Some(AuthenticationLevel::AUTHENTICATED)
    );
    assert_eq!(step_up.level(CredentialKind::Otp), Some(OTP_LEVEL));
    assert_eq!(step_up.level(CredentialKind::WebAuthn), None);
    let below = Standing {
        reached: AuthenticationLevel::AUTHENTICATED,
        credentials: step_up.clone(),
    };
    let done = run(&f, deleting(&f, &otp.id.to_string()), &user, None, &below).await;
    assert_eq!(status(&done), Some(ActionStatus::Error));

    let reached = Standing {
        reached: OTP_LEVEL,
        credentials: step_up,
    };
    let (_, page) = shown(run(&f, deleting(&f, &otp.id.to_string()), &user, None, &reached).await);
    assert!(matches!(page, Page::DeleteCredential { .. }));
}

/// Enables `delete-account` and, when `granted`, gives `user` the role it needs.
async fn allow_deletion(f: &Fixture, user: &User, granted: bool) {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let realm = f.realm.context();
    let action = tx
        .required_actions()
        .get_by_alias(realm, &required_action::DELETE_ACCOUNT.parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    tx.required_actions()
        .update(kc_model::RequiredAction {
            enabled: true,
            ..action
        })
        .await
        .unwrap();
    let client = tx
        .clients()
        .create(Client::new(
            ClientId::generate(),
            realm,
            account::CLIENT_ID.parse().unwrap(),
        ))
        .await
        .unwrap();
    let role = tx
        .roles()
        .create(Role::new(
            RoleId::generate(),
            realm,
            RoleContainer::Client(client.id),
            RoleName::parse(account::role::DELETE_ACCOUNT).unwrap(),
        ))
        .await
        .unwrap();
    if granted {
        tx.users()
            .grant_role(realm, user.id, role.id)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn users_with_the_role_delete_their_account_and_the_login_ends() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    allow_deletion(&f, &user, true).await;
    let standing = Standing::default();

    let (session, page) = shown(
        run(
            &f,
            asking(&f, required_action::DELETE_ACCOUNT),
            &user,
            None,
            &standing,
        )
        .await,
    );
    assert_eq!(page, Page::DeleteAccount);
    let ended = run(&f, session, &user, Some(confirmed()), &standing).await;
    assert!(
        matches!(
            ended.result,
            ActionsResult::Ended {
                message: Message::AccountDeleted,
                ..
            }
        ),
        "{:?}",
        ended.result
    );
    let [event] = ended.events.as_slice() else {
        panic!("one event was expected, got {:?}", ended.events);
    };
    assert_eq!(event.kind, EventKind::DeleteAccount);
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    assert!(
        tx.users()
            .get(f.realm.context(), user.id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn deleting_accounts_needs_the_role_and_the_clients_request() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    allow_deletion(&f, &user, false).await;
    let standing = Standing::default();

    let refused = run(
        &f,
        asking(&f, required_action::DELETE_ACCOUNT),
        &user,
        None,
        &standing,
    )
    .await;
    assert_eq!(status(&refused), Some(ActionStatus::Error));

    let pending = User {
        required_actions: [required_action::DELETE_ACCOUNT.parse().unwrap()]
            .into_iter()
            .collect(),
        ..user
    };
    let unasked = run(&f, f.session(&[]), &pending, None, &standing).await;
    assert!(matches!(unasked.result, ActionsResult::Done { .. }));
}

mod levels {
    use kc_authn::level::CredentialLevels;
    use kc_model::Requirement::{Conditional, Required};
    use kc_model::vocabulary::authenticator::{self as auth, config};
    use kc_model::{AuthenticationFlow, AuthenticationLevel, FlowStep};

    use super::OTP_LEVEL;
    use crate::common::{Fixture, configured, step, sub_flow};

    fn guarded(level: AuthenticationLevel, steps: Vec<FlowStep>) -> FlowStep {
        let raw = level.to_string();
        let condition = configured(
            auth::CONDITIONAL_LEVEL_OF_AUTHENTICATION,
            Required,
            &[(config::LEVEL, raw.as_str())],
        );
        sub_flow(
            &raw,
            Conditional,
            [condition].into_iter().chain(steps).collect(),
        )
    }

    /// The levels of a flow asking for a password at level 1 and an OTP code at level 2.
    pub(super) fn step_up(f: &Fixture) -> CredentialLevels {
        let flow = AuthenticationFlow {
            steps: vec![
                guarded(
                    AuthenticationLevel::AUTHENTICATED,
                    vec![step(auth::USERNAME_PASSWORD_FORM, Required)],
                ),
                guarded(OTP_LEVEL, vec![step(auth::OTP_FORM, Required)]),
            ],
            ..f.flow.clone()
        };
        CredentialLevels::of(&flow, f.engine.registry()).unwrap()
    }
}
