mod common;

use common::{Fixture, configured, step, sub_flow};
use kc_authn::{AuthErrorKind, FlowResult, Page, Run};
use kc_model::FlowStep;
use kc_model::Requirement::{Conditional, Required};
use kc_model::vocabulary::authenticator::{self as auth, config};
use kc_model::vocabulary::config_value;

const SECOND_FACTOR: &str = "second-factor";

/// Signs in with username and password, then asks for an OTP code when `condition` matches.
fn otp_when(condition: FlowStep) -> Vec<FlowStep> {
    vec![
        step(auth::USERNAME_PASSWORD_FORM, Required),
        sub_flow(
            SECOND_FACTOR,
            Conditional,
            vec![condition, step(auth::OTP_FORM, Required)],
        ),
    ]
}

fn asks_for_otp(run: &Run) -> bool {
    match &run.result {
        FlowResult::Challenge(Page::Otp { .. }) => true,
        FlowResult::Authenticated(_) => false,
        other => panic!("OTP page or success expected, got {other:?}"),
    }
}

/// Whether `condition` matches for a user with a password and an OTP credential.
async fn matches(condition: FlowStep) -> bool {
    let f = Fixture::new(|realm| realm).await;
    f.user(true).await;
    let f = f.with_flow(otp_when(condition));
    asks_for_otp(&f.sign_in(f.session(&[])).await)
}

async fn config_error(condition: FlowStep) -> Option<AuthErrorKind> {
    let f = Fixture::new(|realm| realm).await;
    f.user(true).await;
    let f = f.with_flow(otp_when(condition));
    f.try_sign_in(f.session(&[]))
        .await
        .err()
        .map(|err| err.kind())
}

#[tokio::test]
async fn credential_condition_looks_at_the_listed_kinds() {
    let has_otp = |included: &'static str| {
        configured(
            auth::CONDITIONAL_CREDENTIAL,
            Required,
            &[(config::CREDENTIALS, "otp"), (config::INCLUDED, included)],
        )
    };
    assert!(matches(has_otp(config_value::TRUE)).await);
    assert!(!matches(has_otp(config_value::FALSE)).await);
    assert!(
        !matches(configured(
            auth::CONDITIONAL_CREDENTIAL,
            Required,
            &[(config::CREDENTIALS, "passkey##web_authn")],
        ))
        .await
    );
}

#[tokio::test]
async fn unreadable_condition_config_fails_the_run() {
    for config in [
        &[(config::CREDENTIALS, "otp"), (config::INCLUDED, "yes")][..],
        &[(config::CREDENTIALS, "smartcard")],
        &[(config::INCLUDED, config_value::TRUE)],
    ] {
        assert_eq!(
            config_error(configured(auth::CONDITIONAL_CREDENTIAL, Required, config)).await,
            Some(AuthErrorKind::InvalidConfig),
            "{config:?}"
        );
    }
}
