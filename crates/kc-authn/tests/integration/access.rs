use crate::common::{Fixture, configured, step, sub_flow};
use kc_authn::vocabulary::message;
use kc_authn::{AuthErrorKind, Failure, FlowResult, Page, Run};
use kc_model::Requirement::{Alternative, Conditional, Disabled, Required};
use kc_model::vocabulary::authenticator::{self as auth, config};
use kc_model::vocabulary::config_value::TRUE;
use kc_model::{FlowStep, MessageKey, Requirement, Role, RoleContainer, RoleId, RoleName, User};
use kc_storage::Store;

const MEMBER: &str = "member";
const MEMBERS_ONLY: &str = "members-only";

async fn run_signed_in(f: &Fixture, user: &User, steps: Vec<FlowStep>) -> Run {
    let f = f.clone().with_flow(steps);
    Box::pin(f.run(f.session(&[]), None, Some(f.sso(user)))).await
}

fn denied(run: &Run) -> &Failure {
    match &run.result {
        FlowResult::Failed(failure @ Failure::AccessDenied(_)) => failure,
        other => panic!("access should be denied, got {other:?}"),
    }
}

fn key(raw: &str) -> MessageKey {
    MessageKey::parse(raw).unwrap()
}

#[tokio::test]
async fn deny_access_fails_the_flow_with_the_configured_message() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let deny = |config: &[(&str, &str)]| {
        vec![
            step(auth::COOKIE, Required),
            configured(auth::DENY_ACCESS, Required, config),
        ]
    };
    let default = run_signed_in(&f, &user, deny(&[])).await;
    assert_eq!(denied(&default), &Failure::AccessDenied(None));
    assert_eq!(denied(&default).message_key(), message::ACCESS_DENIED);

    let custom = run_signed_in(&f, &user, deny(&[(config::ERROR_MESSAGE, MEMBERS_ONLY)])).await;
    assert_eq!(
        denied(&custom),
        &Failure::AccessDenied(Some(key(MEMBERS_ONLY)))
    );
    assert_eq!(denied(&custom).message_key(), MEMBERS_ONLY);

    let f = f.with_flow(deny(&[(config::ERROR_MESSAGE, "not a key")]));
    let invalid = f.try_run(f.session(&[]), None, Some(f.sso(&user))).await;
    assert_eq!(
        invalid.err().map(|err| err.kind()),
        Some(AuthErrorKind::InvalidConfig)
    );
}

#[tokio::test]
async fn a_conditional_sub_flow_denies_users_without_a_role() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(false).await;
    let steps = vec![
        step(auth::COOKIE, Required),
        sub_flow(
            "outsiders",
            Conditional,
            vec![
                configured(
                    auth::CONDITIONAL_USER_ROLE,
                    Required,
                    &[(config::ROLE, MEMBER), (config::NEGATE, TRUE)],
                ),
                configured(
                    auth::DENY_ACCESS,
                    Required,
                    &[(config::ERROR_MESSAGE, MEMBERS_ONLY)],
                ),
            ],
        ),
    ];
    let outsider = run_signed_in(&f, &user, steps.clone()).await;
    assert_eq!(
        denied(&outsider),
        &Failure::AccessDenied(Some(key(MEMBERS_ONLY)))
    );

    let realm = f.realm.context();
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let member = tx
        .roles()
        .create(Role::new(
            RoleId::generate(),
            realm,
            RoleContainer::Realm,
            RoleName::parse(MEMBER).unwrap(),
        ))
        .await
        .unwrap();
    tx.users()
        .grant_role(realm, user.id, member.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let insider = run_signed_in(&f, &user, steps).await;
    assert_eq!(insider.result, FlowResult::Authenticated(user));
}

#[tokio::test]
async fn allow_access_satisfies_a_level_of_alternatives() {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(true).await;
    let second_factor = |allow: Requirement| {
        vec![
            step(auth::COOKIE, Required),
            sub_flow(
                "second-factor",
                Required,
                vec![
                    step(auth::ALLOW_ACCESS, allow),
                    step(auth::OTP_FORM, Alternative),
                ],
            ),
        ]
    };
    let allowed = run_signed_in(&f, &user, second_factor(Alternative)).await;
    assert_eq!(allowed.result, FlowResult::Authenticated(user.clone()));
    let otp = run_signed_in(&f, &user, second_factor(Disabled)).await;
    assert!(
        matches!(
            otp.result,
            FlowResult::Challenge(Page::Otp { message: None, .. })
        ),
        "{:?}",
        otp.result
    );
}
