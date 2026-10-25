mod common;

use std::time::Duration;

use chrono::{TimeDelta, Utc};
use common::{Fixture, Jar, PASSWORD, query_value};
use kc_authn::vocabulary::{event_detail, field};
use kc_authn::{Form, Message, Page};
use kc_login::{Login, Outcome};
use kc_model::realm::{OtpAlgorithm, OtpDigits};
use kc_model::vocabulary::{account, action_status, attribute, required_action, separator};
use kc_model::{
    Client, ClientId, Credential, CredentialData, CredentialId, CredentialKind, EventKind,
    OtpCredential, OtpMode, RequiredAction, Role, RoleContainer, RoleId, RoleName, Secret,
    UserSession,
};
use kc_oidc::vocabulary::param;
use kc_storage::Store;

const CLIENT: &str = "spa";
const NEW_PASSWORD: &str = "Brand-New-Secret-99";
const UNKNOWN_ACTION: &str = "no-such-action";
const ACCEPTED: &str = "true";
const STALE_MINUTES: i64 = 10;
const OTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
const OTP_PERIOD: Duration = Duration::from_secs(30);

/// A browser signed in with its password.
async fn signed_in(f: &Fixture) -> Jar {
    let started = f.authorize(&Jar::default(), CLIENT, &[]).await;
    let jar = Jar::default().absorb(&started);
    let done = f.answer(&jar, &started, PASSWORD).await;
    jar.absorb(&done)
}

async fn asking(f: &Fixture, jar: &Jar, action: &str) -> Login {
    f.authorize(jar, CLIENT, &[(param::ACTION, action)]).await
}

/// Gives the fixture's user an OTP credential.
async fn add_otp(f: &Fixture) -> CredentialId {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let credential = tx
        .credentials()
        .create(Credential::new(
            CredentialId::generate(),
            f.realm.context(),
            f.user.id,
            CredentialData::Otp(OtpCredential {
                secret: Secret::new(OTP_SECRET),
                algorithm: OtpAlgorithm::Sha1,
                digits: OtpDigits::Six,
                mode: OtpMode::Totp {
                    period: OTP_PERIOD,
                    last_used_step: None,
                },
            }),
            Utc::now(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    credential.id
}

/// Enables `delete-account` and gives the fixture's user the role it needs.
async fn allow_account_deletion(f: &Fixture) {
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let realm = f.realm.context();
    let action = tx
        .required_actions()
        .get_by_alias(realm, &required_action::DELETE_ACCOUNT.parse().unwrap())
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
    tx.users()
        .grant_role(realm, f.user.id, role.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

fn confirmed() -> Form {
    Form::new([(field::DELETE.to_owned(), field::DELETE_CONFIRM.to_owned())])
}

fn reported(login: &Login) -> (Option<String>, Option<String>) {
    (
        query_value(login, param::ACTION),
        query_value(login, param::ACTION_STATUS),
    )
}

fn status(action: &str, status: &str) -> (Option<String>, Option<String>) {
    (Some(action.to_owned()), Some(status.to_owned()))
}

#[tokio::test]
async fn signed_in_users_go_through_the_action_the_client_asks_for() {
    let f = Fixture::new().await;
    let jar = signed_in(&f).await;

    let asked = asking(&f, &jar, required_action::UPDATE_PASSWORD).await;
    assert!(
        matches!(
            asked.outcome,
            Outcome::Page {
                page: Page::UpdatePassword { .. },
                ..
            }
        ),
        "{:?}",
        asked.outcome
    );
    assert!(asked.cancellable);
    let done = f
        .submit(
            &jar,
            &asked,
            Form::new([
                (field::PASSWORD_NEW.to_owned(), NEW_PASSWORD.to_owned()),
                (field::PASSWORD_CONFIRM.to_owned(), NEW_PASSWORD.to_owned()),
            ]),
        )
        .await;
    assert!(query_value(&done, param::CODE).is_some());
    assert_eq!(
        reported(&done),
        status(required_action::UPDATE_PASSWORD, action_status::SUCCESS)
    );
}

#[tokio::test]
async fn users_may_cancel_the_action_and_unknown_actions_are_errors() {
    let f = Fixture::new().await;
    let jar = signed_in(&f).await;

    let asked = asking(&f, &jar, required_action::UPDATE_PASSWORD).await;
    let cancelled = f
        .submit(
            &jar,
            &asked,
            Form::new([(field::CANCEL_ACTION.to_owned(), ACCEPTED.to_owned())]),
        )
        .await;
    assert!(query_value(&cancelled, param::CODE).is_some());
    assert_eq!(
        reported(&cancelled),
        status(required_action::UPDATE_PASSWORD, action_status::CANCELLED)
    );

    let unknown = asking(&f, &jar, UNKNOWN_ACTION).await;
    assert!(query_value(&unknown, param::CODE).is_some());
    assert_eq!(
        reported(&unknown),
        status(UNKNOWN_ACTION, action_status::ERROR)
    );

    let plain = f.authorize(&jar, CLIENT, &[]).await;
    assert_eq!(reported(&plain), (None, None));
}

#[tokio::test]
async fn actions_need_a_recent_authentication() {
    let f = Fixture::new().await;
    let jar = signed_in(&f).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let realm = f.realm.context();
    for session in tx
        .user_sessions()
        .list_for_user(realm, f.user.id, Utc::now())
        .await
        .unwrap()
    {
        tx.user_sessions()
            .update(UserSession {
                authenticated_at: Utc::now() - TimeDelta::minutes(STALE_MINUTES),
                ..session
            })
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();

    let asked = asking(&f, &jar, required_action::UPDATE_PASSWORD).await;
    assert!(
        matches!(
            asked.outcome,
            Outcome::Page {
                page: Page::Login { .. },
                ..
            }
        ),
        "an old session signs in again first, got {:?}",
        asked.outcome
    );
    let action = f.answer(&jar, &asked, PASSWORD).await;
    assert!(matches!(
        action.outcome,
        Outcome::Page {
            page: Page::UpdatePassword { .. },
            ..
        }
    ));
}

#[tokio::test]
async fn users_delete_the_credential_the_client_names() {
    let f = Fixture::new().await;
    f.store_login_events().await;
    let jar = signed_in(&f).await;
    let otp = add_otp(&f).await.to_string();

    let action = format!(
        "{}{}{otp}",
        required_action::DELETE_CREDENTIAL,
        separator::ACTION_PARAMETER
    );
    let asked = asking(&f, &jar, &action).await;
    assert!(
        matches!(
            asked.outcome,
            Outcome::Page {
                page: Page::DeleteCredential {
                    kind: CredentialKind::Otp,
                    ..
                },
                ..
            }
        ),
        "{:?}",
        asked.outcome
    );
    assert!(asked.cancellable);
    let done = f.submit(&jar, &asked, confirmed()).await;
    assert!(query_value(&done, param::CODE).is_some());
    assert_eq!(
        reported(&done),
        status(required_action::DELETE_CREDENTIAL, action_status::SUCCESS)
    );
    let removed = f
        .login_events()
        .await
        .into_iter()
        .find(|event| event.kind == EventKind::RemoveCredential)
        .expect("the removal is recorded");
    assert_eq!(removed.user_id, Some(f.user.id));
    assert_eq!(removed.details.get(event_detail::CREDENTIAL_ID), Some(&otp));

    let again = asking(&f, &jar, &action).await;
    assert_eq!(
        reported(&again),
        status(required_action::DELETE_CREDENTIAL, action_status::ERROR)
    );
}

#[tokio::test]
async fn deleting_the_account_ends_the_login_without_a_code() {
    let f = Fixture::new().await;
    f.store_login_events().await;
    allow_account_deletion(&f).await;
    let jar = signed_in(&f).await;

    let asked = asking(&f, &jar, required_action::DELETE_ACCOUNT).await;
    assert!(
        matches!(
            asked.outcome,
            Outcome::Page {
                page: Page::DeleteAccount,
                ..
            }
        ),
        "{:?}",
        asked.outcome
    );
    let deleted = f.submit(&jar, &asked, confirmed()).await;
    assert_eq!(
        deleted.outcome,
        Outcome::Info {
            message: Message::AccountDeleted,
            link: None
        }
    );
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let realm = f.realm.context();
    assert!(tx.users().get(realm, f.user.id).await.unwrap().is_none());
    assert_eq!(
        tx.user_sessions()
            .list_for_user(realm, f.user.id, Utc::now())
            .await
            .unwrap(),
        Vec::new()
    );
    tx.rollback().await.unwrap();
    assert!(
        f.login_events()
            .await
            .iter()
            .any(|event| event.kind == EventKind::DeleteAccount && event.user_id == Some(f.user.id))
    );

    let after = f.authorize(&jar, CLIENT, &[]).await;
    assert!(
        matches!(
            after.outcome,
            Outcome::Page {
                page: Page::Login { .. },
                ..
            }
        ),
        "the browser is signed out, got {:?}",
        after.outcome
    );
}

#[tokio::test]
async fn accounts_stay_without_the_role() {
    let f = Fixture::new().await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let realm = f.realm.context();
    let action = tx
        .required_actions()
        .get_by_alias(realm, &required_action::DELETE_ACCOUNT.parse().unwrap())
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
    tx.commit().await.unwrap();
    let jar = signed_in(&f).await;

    let refused = asking(&f, &jar, required_action::DELETE_ACCOUNT).await;
    assert!(query_value(&refused, param::CODE).is_some());
    assert_eq!(
        reported(&refused),
        status(required_action::DELETE_ACCOUNT, action_status::ERROR)
    );
}

const UPDATED_EMAIL: &str = "jane@updated.example";
const UPDATED_FIRST_NAME: &str = "Jane";
const UPDATED_LAST_NAME: &str = "Doe";

#[tokio::test]
async fn users_update_their_profile_at_the_clients_request() {
    let f = Fixture::new().await;
    f.store_login_events().await;
    let jar = signed_in(&f).await;

    let asked = asking(&f, &jar, required_action::UPDATE_PROFILE).await;
    assert!(
        matches!(
            asked.outcome,
            Outcome::Page {
                page: Page::UpdateProfile { .. },
                ..
            }
        ),
        "{:?}",
        asked.outcome
    );
    assert!(asked.cancellable);
    let done = f
        .submit(
            &jar,
            &asked,
            Form::new([
                (attribute::EMAIL.to_owned(), UPDATED_EMAIL.to_owned()),
                (
                    attribute::FIRST_NAME.to_owned(),
                    UPDATED_FIRST_NAME.to_owned(),
                ),
                (
                    attribute::LAST_NAME.to_owned(),
                    UPDATED_LAST_NAME.to_owned(),
                ),
            ]),
        )
        .await;
    assert!(
        query_value(&done, param::CODE).is_some(),
        "{:?}",
        done.outcome
    );
    assert_eq!(
        reported(&done),
        status(required_action::UPDATE_PROFILE, action_status::SUCCESS)
    );
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let user = tx
        .users()
        .get(f.realm.context(), f.user.id)
        .await
        .unwrap()
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(user.last_name.as_deref(), Some(UPDATED_LAST_NAME));
    assert!(
        f.login_events()
            .await
            .iter()
            .any(|event| event.kind == EventKind::UpdateProfile && event.user_id == Some(f.user.id))
    );
}
