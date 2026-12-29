use crate::common::{Fixture, PASSWORD, credentials, otp_code, step, sub_flow};
use kc_authn::vocabulary::{field, label};
use kc_authn::{AuthenticatorChoice, FlowResult, Form, Page, Run};
use kc_crypto::hash_recovery_code;
use kc_model::Requirement::{Alternative, Required};
use kc_model::vocabulary::authenticator as auth;
use kc_model::{Credential, CredentialData, CredentialId, FlowStepId, Timestamp, User};
use kc_storage::Store;

const RECOVERY_CODE: &str = "ABCD-EFGH-IJKL-MNOP";
const SECOND_FACTOR: &str = "second factor";
const USERNAME: &str = "jane";

/// The password, then an OTP code or a recovery code; the user, and the recovery code step.
async fn second_factors(f: Fixture, recovery_codes: bool) -> (Fixture, User, FlowStepId) {
    let recovery = step(auth::RECOVERY_CODE_FORM, Alternative);
    let recovery_step = recovery.id;
    let f = f.with_flow(vec![
        step(auth::USERNAME_PASSWORD_FORM, Required),
        sub_flow(
            SECOND_FACTOR,
            Required,
            vec![step(auth::OTP_FORM, Alternative), recovery],
        ),
    ]);
    let user = f.user(true).await;
    if recovery_codes {
        let tx = f.store.begin(f.tenant.context()).await.unwrap();
        tx.credentials()
            .create(Credential::new(
                CredentialId::generate(),
                f.realm.context(),
                user.id,
                CredentialData::RecoveryCodes(vec![hash_recovery_code(RECOVERY_CODE)]),
                Timestamp::now(),
            ))
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    (f, user, recovery_step)
}

fn asking_for_another_way() -> Form {
    Form::new([(field::TRY_ANOTHER_WAY.to_owned(), field::CHECKED.to_owned())])
}

fn choosing(step: FlowStepId) -> Form {
    Form::new([(field::AUTHENTICATOR.to_owned(), step.to_string())])
}

fn recovery_code() -> Form {
    Form::new([(field::RECOVERY_CODE.to_owned(), RECOVERY_CODE.to_owned())])
}

async fn at_second_factor(f: &Fixture) -> Run {
    let login = f.run(f.session(&[]), None, None).await;
    f.run(login.session, Some(credentials(PASSWORD)), None)
        .await
}

fn options(run: &Run) -> Vec<AuthenticatorChoice> {
    match &run.result {
        FlowResult::Challenge(Page::SelectAuthenticator { options }) => options.clone(),
        other => panic!("the list of other ways was expected, got {other:?}"),
    }
}

#[tokio::test]
async fn users_choose_another_way_to_authenticate() {
    let (f, user, recovery) = second_factors(Fixture::new(|realm| realm).await, true).await;
    let otp = at_second_factor(&f).await;
    assert!(matches!(
        otp.result,
        FlowResult::Challenge(Page::Otp { .. })
    ));
    assert!(otp.another_way, "the OTP page offers the recovery code");

    let listed = f
        .run(otp.session, Some(asking_for_another_way()), None)
        .await;
    assert_eq!(
        options(&listed),
        [AuthenticatorChoice {
            step: recovery,
            label: label::RECOVERY_CODE,
        }]
    );
    let chosen = f.run(listed.session, Some(choosing(recovery)), None).await;
    assert!(
        matches!(
            chosen.result,
            FlowResult::Challenge(Page::RecoveryCode { .. })
        ),
        "{:?}",
        chosen.result
    );
    assert!(chosen.another_way, "the recovery code page offers OTP back");
    let done = f.run(chosen.session, Some(recovery_code()), None).await;
    assert!(
        matches!(&done.result, FlowResult::Authenticated(signed_in) if signed_in.id == user.id),
        "{:?}",
        done.result
    );
}

#[tokio::test]
async fn ways_the_user_cannot_use_are_not_offered() {
    let (f, ..) = second_factors(Fixture::new(|realm| realm).await, false).await;
    let otp = at_second_factor(&f).await;
    assert!(!otp.another_way);
    let again = f
        .run(otp.session, Some(asking_for_another_way()), None)
        .await;
    assert!(
        matches!(again.result, FlowResult::Challenge(Page::Otp { .. })),
        "without other ways the page shows again: {:?}",
        again.result
    );
}

#[tokio::test]
async fn only_listed_ways_can_be_chosen() {
    let (f, ..) = second_factors(Fixture::new(|realm| realm).await, true).await;
    let otp = at_second_factor(&f).await;
    let listed = f
        .run(otp.session, Some(asking_for_another_way()), None)
        .await;
    let offered = options(&listed);
    let unlisted = f
        .run(listed.session, Some(choosing(FlowStepId::generate())), None)
        .await;
    assert_eq!(options(&unlisted), offered, "the list shows again");
    let refreshed = f.run(unlisted.session, None, None).await;
    assert_eq!(options(&refreshed), offered);
}

#[tokio::test]
async fn alternatives_of_a_sub_flow_are_offered_by_their_first_step() {
    let f = Fixture::new(|realm| realm).await.with_flow(vec![
        step(auth::USERNAME_FORM, Required),
        sub_flow(
            SECOND_FACTOR,
            Required,
            vec![
                step(auth::PASSWORD_FORM, Alternative),
                sub_flow(
                    SECOND_FACTOR,
                    Alternative,
                    vec![step(auth::OTP_FORM, Required)],
                ),
            ],
        ),
    ]);
    let user = f.user(true).await;
    let login = f.run(f.session(&[]), None, None).await;
    let username = Form::new([(field::USERNAME.to_owned(), USERNAME.to_owned())]);
    let password = f.run(login.session, Some(username), None).await;
    assert!(matches!(
        password.result,
        FlowResult::Challenge(Page::Password { .. })
    ));
    let listed = f
        .run(password.session, Some(asking_for_another_way()), None)
        .await;
    let [offered] = options(&listed).try_into().unwrap();
    assert_eq!(offered.label, label::OTP);
    let otp = f
        .run(listed.session, Some(choosing(offered.step)), None)
        .await;
    assert!(matches!(
        otp.result,
        FlowResult::Challenge(Page::Otp { .. })
    ));
    let done = f
        .run(otp.session, Some(otp_code(Timestamp::now())), None)
        .await;
    assert_eq!(done.result, FlowResult::Authenticated(user));
}
