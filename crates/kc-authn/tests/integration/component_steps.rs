use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kc_authn::component::{
    ComponentAuthenticator, ComponentError, ComponentField, ComponentInput, ComponentPage,
    MAX_FIELDS, StepCall, StepComponent, StepDecision,
};
use kc_authn::{
    AuthErrorKind, ConfigError, Failure, FlowEngine, FlowProblem, FlowResult, Form, Page, Provider,
    Run, StepProblem, builtin,
};
use kc_model::Requirement::Required;
use kc_model::realm::{BruteForcePolicy, BruteForceProtection, Lockout};
use kc_model::vocabulary::authenticator as auth;
use kc_model::{EventKind, Realm, StringMap};

use crate::common::{Fixture, PASSWORD, configured, credentials, provider, step};

const RIDDLE: &str = "riddle";
const ANSWER: &str = "answer";
pub(crate) const RIGHT: &str = "42";
const WRONG: &str = "41";
/// What the riddle keeps between its pages: the id of the user it asked.
const ASKED: &str = "asked";
const MODE: &str = "mode";
const BROKEN: &str = "broken";
const HUGE: &str = "huge";

/// Asks the identified user a riddle; the `mode` setting makes it fail or describe a page too
/// large.
pub(crate) struct Riddle;

pub(crate) fn page(error: bool) -> ComponentPage {
    ComponentPage {
        title: "Riddle".to_owned(),
        message: error.then(|| "Wrong".to_owned()),
        error,
        fields: vec![ComponentField {
            name: ANSWER.to_owned(),
            label: "Answer".to_owned(),
            input: ComponentInput::Code,
            required: true,
            value: None,
        }],
        submit: "Answer".to_owned(),
    }
}

#[async_trait]
impl StepComponent for Riddle {
    fn requires_user(&self) -> bool {
        true
    }

    fn check_settings(&self, settings: Option<&StringMap>) -> Result<(), ComponentError> {
        match settings.and_then(|settings| settings.get(MODE)) {
            Some(mode) if mode != BROKEN && mode != HUGE => {
                Err(ComponentError::new(format!("no mode {mode}")))
            }
            _ => Ok(()),
        }
    }

    async fn authenticate(&self, call: StepCall<'_>) -> Result<StepDecision, ComponentError> {
        let asked = call
            .user
            .map(|user| user.id.to_string())
            .unwrap_or_default();
        match call.settings.get(MODE).map(String::as_str) {
            Some(BROKEN) => Err(ComponentError::new("the riddle service is down")),
            Some(HUGE) => Ok(StepDecision::Challenge {
                page: ComponentPage {
                    fields: page(false)
                        .fields
                        .into_iter()
                        .cycle()
                        .take(MAX_FIELDS + 1)
                        .collect(),
                    ..page(false)
                },
                state: StringMap::new(),
            }),
            _ => Ok(StepDecision::Challenge {
                page: page(false),
                state: StringMap::from([(ASKED.to_owned(), asked)]),
            }),
        }
    }

    async fn action(
        &self,
        call: StepCall<'_>,
        form: &[(String, String)],
    ) -> Result<StepDecision, ComponentError> {
        let asked = call.user.map(|user| user.id.to_string());
        if call.state.get(ASKED) != asked.as_ref() {
            return Err(ComponentError::new("the state was lost"));
        }
        let right = form
            .iter()
            .any(|(name, value)| name == ANSWER && value == RIGHT);
        Ok(if right {
            StepDecision::Success
        } else {
            StepDecision::Failed {
                page: page(true),
                state: call.state.clone(),
            }
        })
    }
}

pub(crate) fn answer(value: &str) -> Form {
    Form::new([(ANSWER.to_owned(), value.to_owned())])
}

/// The password form, then the riddle with `settings`.
fn with_riddle(f: Fixture, settings: &[(&str, &str)]) -> Fixture {
    let riddle = ComponentAuthenticator::new(Arc::new(Riddle));
    let registry =
        builtin::built_in().with(provider(RIDDLE), Provider::Authenticator(Arc::new(riddle)));
    Fixture {
        engine: FlowEngine::new(registry),
        ..f
    }
    .with_flow(vec![
        step(auth::USERNAME_PASSWORD_FORM, Required),
        configured(RIDDLE, Required, settings),
    ])
}

/// A login past the password, at the riddle's page.
async fn asked(f: &Fixture) -> Run {
    let first = f.run(f.session(&[]), None, None).await;
    f.run(first.session, Some(credentials(PASSWORD)), None)
        .await
}

#[tokio::test]
async fn component_steps_show_their_page_keep_their_state_and_pass_right_answers() {
    let f = with_riddle(Fixture::new(|realm| realm).await, &[]);
    let user = f.user(false).await;
    let asked = asked(&f).await;
    assert_eq!(
        asked.result,
        FlowResult::Challenge(Page::Component(page(false)))
    );

    let wrong = f.run(asked.session, Some(answer(WRONG)), None).await;
    assert_eq!(
        wrong.result,
        FlowResult::Challenge(Page::Component(page(true)))
    );

    let right = f.run(wrong.session, Some(answer(RIGHT)), None).await;
    assert!(
        matches!(&right.result, FlowResult::Authenticated(signed_in) if signed_in.id == user.id),
        "{:?}",
        right.result
    );
}

#[tokio::test]
async fn wrong_answers_count_as_failed_second_factors() {
    let policy = BruteForcePolicy {
        lockout: Lockout::Permanent,
        failure_factor: NonZeroU32::new(100).unwrap(),
        quick_login_check: Duration::ZERO,
        max_second_factor_failures: NonZeroU32::new(2),
        ..BruteForcePolicy::default()
    };
    let guarded = |realm| Realm {
        brute_force: BruteForceProtection::Enabled(policy),
        ..realm
    };
    let f = with_riddle(Fixture::new(guarded).await, &[]);
    f.user(false).await;
    let locked = |run: &Run| {
        run.events
            .iter()
            .any(|event| event.kind == EventKind::UserDisabledByPermanentLockout)
    };
    let first = asked(&f).await;
    let once = f.run(first.session, Some(answer(WRONG)), None).await;
    let after_once = locked(&once);
    let twice = f.run(once.session, Some(answer(WRONG)), None).await;
    let after_twice = locked(&twice);
    let thrice = f.run(twice.session, Some(answer(WRONG)), None).await;
    let lockouts = [after_once, after_twice, locked(&thrice)];
    assert_eq!(lockouts, [false, false, true]);
}

#[tokio::test]
async fn components_that_fail_or_overflow_their_page_fail_the_login() {
    for mode in [BROKEN, HUGE] {
        let f = with_riddle(Fixture::new(|realm| realm).await, &[(MODE, mode)]);
        f.user(false).await;
        let first = f.run(f.session(&[]), None, None).await;
        let failed = f
            .try_run(first.session, Some(credentials(PASSWORD)), None)
            .await;
        assert_eq!(
            failed.err().map(|error| error.kind()),
            Some(AuthErrorKind::Component),
            "{mode}"
        );
    }
}

#[test]
fn flows_naming_settings_the_component_refuses_are_invalid() {
    let riddle = ComponentAuthenticator::new(Arc::new(Riddle));
    let registry =
        builtin::built_in().with(provider(RIDDLE), Provider::Authenticator(Arc::new(riddle)));
    let flow = |mode: &str| vec![configured(RIDDLE, Required, &[(MODE, mode)])];
    assert_eq!(registry.check(&flow(BROKEN)), Vec::new());
    assert_eq!(
        registry.check(&flow("riddles")),
        vec![FlowProblem {
            path: vec![0],
            problem: StepProblem::InvalidConfig(ConfigError::refused("no mode riddles")),
        }]
    );
}

#[tokio::test]
async fn locked_out_users_answers_do_not_reach_the_component() {
    let policy = BruteForcePolicy {
        lockout: Lockout::Temporary,
        failure_factor: NonZeroU32::new(2).unwrap(),
        quick_login_check: Duration::ZERO,
        ..BruteForcePolicy::default()
    };
    let guarded = |realm| Realm {
        brute_force: BruteForceProtection::Enabled(policy),
        ..realm
    };
    let f = with_riddle(Fixture::new(guarded).await, &[]);
    f.user(false).await;
    let first = asked(&f).await;
    let once = f.run(first.session, Some(answer(WRONG)), None).await;
    let twice = f.run(once.session, Some(answer(WRONG)), None).await;
    let right = f.run(twice.session, Some(answer(RIGHT)), None).await;
    assert_eq!(
        right.result,
        FlowResult::Failed(Failure::NotAuthenticated),
        "a failure that does not tell the lockout"
    );
}

#[tokio::test]
async fn wrong_answers_run_out_whatever_the_realm_counts() {
    let f = with_riddle(Fixture::new(|realm| realm).await, &[]);
    f.user(false).await;
    for _ in 0..kc_authn::builtin::MAX_WRONG_CODES {
        let first = asked(&f).await;
        let wrong = f.run(first.session, Some(answer(WRONG)), None).await;
        assert_eq!(
            wrong.result,
            FlowResult::Challenge(Page::Component(page(true)))
        );
    }
    let first = asked(&f).await;
    let right = f.run(first.session, Some(answer(RIGHT)), None).await;
    assert_eq!(
        right.result,
        FlowResult::Failed(Failure::NotAuthenticated),
        "a new login got more guesses"
    );
}
