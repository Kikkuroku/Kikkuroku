use crate::common::{Fixture, PASSWORD, configured, credentials, otp_code, step, sub_flow};
use kc_authn::level::{Achievement, FlowLevels, LevelGuard};
use kc_authn::{FlowResult, Page, Run};
use kc_model::Requirement::{Alternative, Conditional, Disabled, Required};
use kc_model::vocabulary::authenticator::{self as auth, config};
use kc_model::{
    Assurance, AuthenticationFlow, AuthenticationLevel, AuthenticationMethod,
    AuthenticationSession, CredentialKind, FlowStep, Prompt, RequestedLevel, SignIn, TimeDelta,
    Timestamp, User, UserSession,
};

const PASSWORD_LEVEL: AuthenticationLevel = AuthenticationLevel::new(1);
const OTP_LEVEL: AuthenticationLevel = AuthenticationLevel::new(2);
/// Seconds the OTP level counts for later logins.
const OTP_MAX_AGE: &str = "300";

fn level(level: AuthenticationLevel, max_age: Option<&str>, steps: Vec<FlowStep>) -> FlowStep {
    let raw = level.to_string();
    let entries: Vec<(&str, &str)> = [(config::LEVEL, raw.as_str())]
        .into_iter()
        .chain(max_age.map(|max_age| (config::MAX_AGE, max_age)))
        .collect();
    let condition = configured(
        auth::CONDITIONAL_LEVEL_OF_AUTHENTICATION,
        Required,
        &entries,
    );
    sub_flow(
        &format!("level {level}"),
        Conditional,
        [condition].into_iter().chain(steps).collect(),
    )
}

/// The cookie, else a password at level 1 and an OTP code at level 2.
fn step_up_flow() -> Vec<FlowStep> {
    vec![
        step(auth::COOKIE, Alternative),
        sub_flow(
            "forms",
            Alternative,
            vec![
                level(
                    PASSWORD_LEVEL,
                    None,
                    vec![step(auth::USERNAME_PASSWORD_FORM, Required)],
                ),
                level(
                    OTP_LEVEL,
                    Some(OTP_MAX_AGE),
                    vec![step(auth::OTP_FORM, Required)],
                ),
            ],
        ),
    ]
}

async fn setup() -> (Fixture, User) {
    let f = Fixture::new(|realm| realm).await;
    let user = f.user(true).await;
    (f.with_flow(step_up_flow()), user)
}

fn requesting(f: &Fixture, prompt: &[Prompt], level: AuthenticationLevel) -> AuthenticationSession {
    f.session(prompt)
        .with_requested_level(Some(RequestedLevel::Voluntary(level)))
}

/// `user`'s single sign-on session that reached `levels`, `minutes` ago each.
fn sso_at(f: &Fixture, user: &User, levels: &[(AuthenticationLevel, i64)]) -> UserSession {
    let assurance = levels
        .iter()
        .fold(Assurance::default(), |assurance, (level, minutes)| {
            assurance.with_level(*level, Timestamp::now() - TimeDelta::minutes(*minutes))
        });
    UserSession {
        assurance,
        ..f.sso(user)
    }
}

fn page(run: &Run) -> &Page {
    match &run.result {
        FlowResult::Challenge(page) => page,
        other => panic!("a page was expected, got {other:?}"),
    }
}

fn levels_of(run: &Run) -> Vec<AuthenticationLevel> {
    run.session
        .assurance
        .levels
        .iter()
        .map(|(level, _)| level)
        .collect()
}

#[tokio::test]
async fn logins_without_a_requested_level_stop_at_the_first_level() {
    let (f, user) = setup().await;
    let login = f.run(f.session(&[]), None, None).await;
    assert!(matches!(page(&login), Page::Login { .. }));
    let done = f
        .run(login.session, Some(credentials(PASSWORD)), None)
        .await;
    assert_eq!(done.result, FlowResult::Authenticated(user));
    assert_eq!(levels_of(&done), [PASSWORD_LEVEL]);
    assert_eq!(
        done.session.assurance.methods,
        [AuthenticationMethod::Password].into()
    );
}

#[tokio::test]
async fn requested_levels_run_every_level_up_to_them() {
    let (f, user) = setup().await;
    let login = f.run(requesting(&f, &[], OTP_LEVEL), None, None).await;
    let otp = f
        .run(login.session, Some(credentials(PASSWORD)), None)
        .await;
    assert!(matches!(page(&otp), Page::Otp { .. }));
    let done = f
        .run(otp.session, Some(otp_code(Timestamp::now())), None)
        .await;
    assert_eq!(done.result, FlowResult::Authenticated(user));
    assert_eq!(levels_of(&done), [PASSWORD_LEVEL, OTP_LEVEL]);
    assert_eq!(done.session.assurance.methods.len(), 2);
    let levels = FlowLevels::of(&f.flow, f.engine.registry()).unwrap();
    let achieved = Achievement::of(&levels, None, &done.session, Timestamp::now());
    assert_eq!(achieved.level, OTP_LEVEL);
    assert!(matches!(achieved.sign_in, SignIn::Fresh(_)));
}

#[tokio::test]
async fn single_sign_on_steps_up_with_the_missing_levels_only() {
    let (f, user) = setup().await;
    let sso = sso_at(&f, &user, &[(PASSWORD_LEVEL, 30)]);
    let otp = f
        .run(requesting(&f, &[], OTP_LEVEL), None, Some(sso.clone()))
        .await;
    assert!(matches!(page(&otp), Page::Otp { .. }), "no password again");
    assert_eq!(otp.session.user_id, Some(user.id));
    let done = f
        .run(
            otp.session,
            Some(otp_code(Timestamp::now())),
            Some(sso.clone()),
        )
        .await;
    assert_eq!(done.result, FlowResult::Authenticated(user));
    assert_eq!(levels_of(&done), [OTP_LEVEL]);
    let levels = FlowLevels::of(&f.flow, f.engine.registry()).unwrap();
    let achieved = Achievement::of(&levels, Some(&sso), &done.session, Timestamp::now());
    assert_eq!(achieved.level, OTP_LEVEL);
    assert!(matches!(achieved.sign_in, SignIn::StepUp(_)));
}

#[tokio::test]
async fn sessions_holding_the_requested_level_are_reused() {
    let (f, user) = setup().await;
    let sso = sso_at(&f, &user, &[(PASSWORD_LEVEL, 30), (OTP_LEVEL, 1)]);
    let reused = f
        .run(requesting(&f, &[], OTP_LEVEL), None, Some(sso.clone()))
        .await;
    assert_eq!(reused.result, FlowResult::Authenticated(user));
    let levels = FlowLevels::of(&f.flow, f.engine.registry()).unwrap();
    let achieved = Achievement::of(&levels, Some(&sso), &reused.session, Timestamp::now());
    assert_eq!(achieved.level, OTP_LEVEL);
    assert_eq!(achieved.sign_in, SignIn::SingleSignOn);
}

#[tokio::test]
async fn levels_older_than_their_max_age_are_asked_for_again() {
    let (f, user) = setup().await;
    let sso = sso_at(&f, &user, &[(PASSWORD_LEVEL, 30), (OTP_LEVEL, 10)]);
    let otp = f.run(requesting(&f, &[], OTP_LEVEL), None, Some(sso)).await;
    assert!(matches!(page(&otp), Page::Otp { .. }));
}

#[tokio::test]
async fn prompt_login_ignores_the_levels_of_the_session() {
    let (f, user) = setup().await;
    let sso = sso_at(&f, &user, &[(PASSWORD_LEVEL, 1), (OTP_LEVEL, 1)]);
    let login = f
        .run(
            requesting(&f, &[Prompt::Login], OTP_LEVEL),
            None,
            Some(sso.clone()),
        )
        .await;
    assert!(matches!(page(&login), Page::Login { .. }));
    let otp = f
        .run(login.session, Some(credentials(PASSWORD)), Some(sso))
        .await;
    assert!(matches!(page(&otp), Page::Otp { .. }));
}

#[tokio::test]
async fn flows_know_their_levels() {
    let (f, _) = setup().await;
    let levels = FlowLevels::of(&f.flow, f.engine.registry()).unwrap();
    assert_eq!(
        levels.levels().collect::<Vec<_>>(),
        [PASSWORD_LEVEL, OTP_LEVEL]
    );
    assert_eq!(levels.highest(), OTP_LEVEL);
    let expected = FlowLevels::default()
        .with(LevelGuard {
            level: PASSWORD_LEVEL,
            max_age: std::time::Duration::from_secs(36_000),
        })
        .with(LevelGuard {
            level: OTP_LEVEL,
            max_age: std::time::Duration::from_secs(300),
        });
    assert_eq!(levels, expected);
}

#[tokio::test]
async fn flows_know_the_kinds_of_credentials_their_enabled_steps_check() {
    let (f, _) = setup().await;
    let flow = AuthenticationFlow {
        steps: f
            .flow
            .steps
            .iter()
            .cloned()
            .chain([
                step(auth::WEBAUTHN, Disabled),
                sub_flow(
                    auth::RECOVERY_CODE_FORM,
                    Disabled,
                    vec![step(auth::RECOVERY_CODE_FORM, Required)],
                ),
            ])
            .collect(),
        ..f.flow.clone()
    };

    let kinds = f.engine.registry().credential_kinds(&flow);

    assert_eq!(
        kinds.into_iter().collect::<Vec<_>>(),
        [CredentialKind::Password, CredentialKind::Otp]
    );
}
