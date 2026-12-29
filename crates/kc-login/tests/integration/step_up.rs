use std::time::Duration;

use crate::common::{Fixture, Jar, PASSWORD, query_value};
use kc_authn::vocabulary::field;
use kc_authn::{Form, Page};
use kc_crypto::from_base32;
use kc_crypto::otp::{hotp, totp_step};
use kc_login::{Login, Outcome};
use kc_model::realm::{OtpAlgorithm, OtpDigits};
use kc_model::vocabulary::authenticator::{self as auth, config};
use kc_model::vocabulary::{action_status, required_action, separator};
use kc_model::{
    AcrLevels, Alias, AuthenticationFlow, AuthenticationFlowId, AuthenticationLevel, Credential,
    CredentialData, CredentialId, CredentialKind, FlowKind, FlowStep, FlowStepId, OtpCredential,
    OtpMode, ProviderId, Realm, Requirement, Secret, StepAction, StringMap, SubFlow, Timestamp,
};
use kc_oidc::vocabulary::{param, prompt};
use kc_storage::Store;
use serde_json::json;

const OTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
const OTP_PERIOD: Duration = Duration::from_secs(30);
/// Seconds the OTP level counts for later logins.
const OTP_MAX_AGE: &str = "300";

fn provider(id: &str) -> ProviderId {
    ProviderId::parse(id).unwrap()
}

fn step(id: &str, requirement: Requirement) -> FlowStep {
    FlowStep::authenticator(FlowStepId::generate(), requirement, provider(id))
}

/// A conditional sub-flow guarded by a level condition.
fn level(level: u32, max_age: Option<&str>, authenticator: &str) -> FlowStep {
    let config: StringMap = [(config::LEVEL, level.to_string())]
        .into_iter()
        .chain(max_age.map(|max_age| (config::MAX_AGE, max_age.to_owned())))
        .map(|(key, value)| (key.to_owned(), value))
        .collect();
    let condition = FlowStep::new(
        FlowStepId::generate(),
        Requirement::Required,
        StepAction::Authenticator {
            provider: provider(auth::CONDITIONAL_LEVEL_OF_AUTHENTICATION),
            config: Some(config),
        },
    );
    FlowStep::sub_flow(
        FlowStepId::generate(),
        Requirement::Conditional,
        SubFlow::new(
            format!("level {level}"),
            [condition, step(authenticator, Requirement::Required)],
        ),
    )
}

/// A realm whose browser flow asks for a password at level 1 (`silver`) and an OTP code at
/// level 2 (`gold`), with `jane` holding both credentials.
async fn step_up_realm(mapping: &[(&str, u32)]) -> Fixture {
    let f = Fixture::new().await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let realm = f.realm.context();
    let flow = tx
        .authentication_flows()
        .create(
            AuthenticationFlow::new(
                AuthenticationFlowId::generate(),
                realm,
                Alias::parse("step-up").unwrap(),
                FlowKind::User,
            )
            .with_steps([
                step(auth::COOKIE, Requirement::Alternative),
                FlowStep::sub_flow(
                    FlowStepId::generate(),
                    Requirement::Alternative,
                    SubFlow::new(
                        "forms",
                        [
                            level(1, None, auth::USERNAME_PASSWORD_FORM),
                            level(2, Some(OTP_MAX_AGE), auth::OTP_FORM),
                        ],
                    ),
                ),
            ]),
        )
        .await
        .unwrap();
    let stored = tx.realms().get(realm).await.unwrap().unwrap();
    let acr_levels: AcrLevels = mapping
        .iter()
        .map(|(acr, level)| (acr.parse().unwrap(), AuthenticationLevel::new(*level)))
        .collect();
    tx.realms()
        .update(Realm {
            acr_levels,
            flows: kc_model::realm::FlowBindings {
                browser: Some(flow.id),
                ..stored.flows.clone()
            },
            ..stored
        })
        .await
        .unwrap();
    tx.credentials()
        .create(Credential::new(
            CredentialId::generate(),
            realm,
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
            Timestamp::now(),
        ))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    f
}

const SILVER_GOLD: [(&str, u32); 2] = [("silver", 1), ("gold", 2)];

fn otp_code() -> Form {
    let code = hotp(
        &from_base32(OTP_SECRET).unwrap(),
        totp_step(Timestamp::now(), OTP_PERIOD),
        OtpDigits::Six,
        OtpAlgorithm::Sha1,
    )
    .unwrap();
    Form::new([(field::OTP.to_owned(), code)])
}

fn shows(login: &Login) -> &Page {
    match &login.outcome {
        Outcome::Page { page, .. } => page,
        other => panic!("a page was expected, got {other:?}"),
    }
}

/// Signs `jane` in with her password and returns the browser's cookies.
async fn signed_in(f: &Fixture) -> Jar {
    let started = f.authorize(&Jar::default(), "spa", &[]).await;
    let jar = Jar::default().absorb(&started);
    let done = f.answer(&jar, &started, PASSWORD).await;
    let code = query_value(&done, param::CODE).expect("a code after the password");
    assert_eq!(f.exchange("spa", &code).await.claims["acr"], "silver");
    jar.absorb(&done)
}

#[tokio::test]
async fn step_up_asks_only_for_the_missing_level() {
    let f = step_up_realm(&SILVER_GOLD).await;
    let jar = signed_in(&f).await;

    let stepping_up = f
        .authorize(&jar, "other", &[(param::ACR_VALUES, "gold")])
        .await;
    assert!(matches!(shows(&stepping_up), Page::Otp { .. }));
    let done = f.submit(&jar, &stepping_up, otp_code()).await;
    let code = query_value(&done, param::CODE).unwrap();
    let stepped_up = f.tokens("other", &code).await;
    assert_eq!(stepped_up.access.claims["acr"], "gold");
    let id_token = stepped_up.id.expect("an ID token for openid");
    assert_eq!(id_token.claims["acr"], "gold");
    assert_eq!(id_token.claims["amr"], json!(["otp", "pwd"]));
    let jar = jar.absorb(&done);

    let reused = f
        .authorize(&jar, "spa", &[(param::ACR_VALUES, "gold")])
        .await;
    let code = query_value(&reused, param::CODE).expect("the session holds gold");
    let tokens = f.tokens("spa", &code).await;
    assert_eq!(tokens.access.claims["acr"], "gold");
    let reused_id = tokens.id.unwrap();
    assert_eq!(
        reused_id.claims["auth_time"], id_token.claims["auth_time"],
        "single sign-on does not authenticate"
    );
    assert_eq!(reused_id.claims["amr"], json!(["otp", "pwd"]));
}

#[tokio::test]
async fn supported_acr_values_name_mapped_values_and_levels() {
    let f = step_up_realm(&SILVER_GOLD).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let realm = tx.realms().get(f.realm.context()).await.unwrap().unwrap();
    let supported: Vec<String> = f
        .service
        .supported_acr_values(tx.as_ref(), &realm)
        .await
        .unwrap()
        .into_iter()
        .map(String::from)
        .collect();
    assert_eq!(supported, ["gold", "silver", "0", "1", "2"]);
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn passwords_alone_are_reported_as_such() {
    let f = step_up_realm(&SILVER_GOLD).await;
    let started = f.authorize(&Jar::default(), "spa", &[]).await;
    let jar = Jar::default().absorb(&started);
    let done = f.answer(&jar, &started, PASSWORD).await;
    let code = query_value(&done, param::CODE).unwrap();
    let id_token = f.tokens("spa", &code).await.id.unwrap();
    assert_eq!(id_token.claims["amr"], json!(["pwd"]));
    let auth_time = id_token.claims["auth_time"].as_i64().unwrap();
    assert!((Timestamp::now().unix_seconds() - auth_time).abs() <= 5);
}

#[tokio::test]
async fn prompt_none_reports_levels_it_cannot_reach() {
    let f = step_up_realm(&SILVER_GOLD).await;
    let jar = signed_in(&f).await;
    let silent = |acr: &'static str| [(param::PROMPT, prompt::NONE), (param::ACR_VALUES, acr)];
    let unmet = f.authorize(&jar, "other", &silent("gold")).await;
    assert_eq!(
        query_value(&unmet, param::ERROR).as_deref(),
        Some("unmet_authentication_requirements")
    );
    let met = f.authorize(&jar, "other", &silent("silver")).await;
    let code = query_value(&met, param::CODE).expect("the session holds silver");
    assert_eq!(f.exchange("other", &code).await.claims["acr"], "silver");
    let stale = f
        .authorize(
            &jar,
            "other",
            &[(param::PROMPT, prompt::NONE), (param::MAX_AGE, "0")],
        )
        .await;
    assert_eq!(
        query_value(&stale, param::ERROR).as_deref(),
        Some("login_required")
    );
}

#[tokio::test]
async fn max_age_and_prompt_login_authenticate_again() {
    let f = step_up_realm(&SILVER_GOLD).await;
    let jar = signed_in(&f).await;
    let aged = f.authorize(&jar, "other", &[(param::MAX_AGE, "0")]).await;
    assert!(matches!(shows(&aged), Page::Login { .. }));
    let prompted = f
        .authorize(&jar, "other", &[(param::PROMPT, prompt::LOGIN)])
        .await;
    assert!(matches!(shows(&prompted), Page::Login { .. }));
}

#[tokio::test]
async fn essential_acr_values_without_a_level_are_refused_at_once() {
    let f = step_up_realm(&SILVER_GOLD).await;
    let claims = r#"{"id_token": {"acr": {"essential": true, "values": ["platinum"]}}}"#;
    let refused = f
        .authorize(&Jar::default(), "spa", &[(param::CLAIMS, claims)])
        .await;
    assert_eq!(
        query_value(&refused, param::ERROR).as_deref(),
        Some("unmet_authentication_requirements")
    );
}

#[tokio::test]
async fn essential_levels_the_flow_cannot_reach_fail_after_the_flow() {
    let f = step_up_realm(&[("silver", 1), ("gold", 2), ("platinum", 3)]).await;
    let claims = r#"{"id_token": {"acr": {"essential": true, "values": ["platinum"]}}}"#;
    let started = f
        .authorize(&Jar::default(), "spa", &[(param::CLAIMS, claims)])
        .await;
    let jar = Jar::default().absorb(&started);
    let otp = f.answer(&jar, &started, PASSWORD).await;
    assert!(matches!(shows(&otp), Page::Otp { .. }));
    let done = f.submit(&jar, &otp, otp_code()).await;
    assert_eq!(
        query_value(&done, param::ERROR).as_deref(),
        Some("unmet_authentication_requirements")
    );
    assert!(done.cookies.identity.is_none());
}

#[tokio::test]
async fn credentials_are_deleted_only_at_the_level_they_are_checked_at() {
    let f = step_up_realm(&SILVER_GOLD).await;
    let jar = signed_in(&f).await;
    let tx = f.store.begin(f.tenant.context()).await.unwrap();
    let otp = tx
        .credentials()
        .list_for_user(f.realm.context(), f.user.id)
        .await
        .unwrap()
        .into_iter()
        .find(|credential| credential.kind() == CredentialKind::Otp)
        .unwrap();
    tx.rollback().await.unwrap();
    let action = format!(
        "{}{}{}",
        required_action::DELETE_CREDENTIAL,
        separator::ACTION_PARAMETER,
        otp.id
    );

    let silver = f.authorize(&jar, "spa", &[(param::ACTION, &action)]).await;
    assert_eq!(
        query_value(&silver, param::ACTION_STATUS).as_deref(),
        Some(action_status::ERROR),
        "a password does not let users delete their OTP credential"
    );

    let gold = f
        .authorize(
            &jar,
            "spa",
            &[(param::ACTION, &action), (param::ACR_VALUES, "gold")],
        )
        .await;
    assert!(matches!(shows(&gold), Page::Otp { .. }));
    let asked = f.submit(&jar, &gold, otp_code()).await;
    assert!(
        matches!(shows(&asked), Page::DeleteCredential { .. }),
        "{:?}",
        asked.outcome
    );
}
