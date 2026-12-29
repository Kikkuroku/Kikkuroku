use std::sync::Arc;

use kc_authn::component::{
    ComponentField, ComponentInput, ComponentPage, StepCall, StepComponent, StepDecision,
};
use kc_model::{
    ClientIdentifier, Locale, RealmContext, RealmId, StringMap, TenantContext, TenantId, User,
    UserId,
};
use kc_wasm::{Component, ComponentStep, ExtensionPoint, Runtime};
use serde_json::json;

use crate::support::{limits, settings};

pub(crate) const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/test-authenticator.wasm"
);
const RIGHT: &str = "blue";

/// A login at a step, of `jane` to `app`.
pub(crate) struct Login {
    pub(crate) realm: RealmContext,
    pub(crate) client: ClientIdentifier,
    pub(crate) user: User,
}

impl Login {
    pub(crate) fn new() -> Self {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        Self {
            realm,
            client: "app".parse().unwrap(),
            user: User::new(
                UserId::generate(),
                realm,
                "jane".parse().unwrap(),
                kc_model::Timestamp::now(),
            ),
        }
    }

    pub(crate) fn call<'a>(
        &'a self,
        settings: &'a StringMap,
        locales: &'a [Locale],
        state: &'a StringMap,
    ) -> StepCall<'a> {
        StepCall {
            realm: self.realm,
            settings,
            client: &self.client,
            user: Some(&self.user),
            locales,
            state,
        }
    }
}

async fn step(runtime: &Arc<Runtime>) -> ComponentStep {
    let bytes = tokio::fs::read(FIXTURE).await.unwrap();
    let component = Component::load(runtime, "test-authenticator", bytes)
        .await
        .unwrap();
    assert!(component.decides_steps() && component.requires_user());
    assert_eq!(
        component.points().iter().copied().collect::<Vec<_>>(),
        [
            ExtensionPoint::Authenticator,
            ExtensionPoint::RequiredAction
        ]
    );
    ComponentStep::new(Arc::clone(runtime), Arc::new(component), &json!({})).unwrap()
}

fn page(title: &str, message: Option<&str>, submit: &str) -> ComponentPage {
    ComponentPage {
        title: title.to_owned(),
        message: message.map(str::to_owned),
        error: message.is_some(),
        fields: vec![ComponentField {
            name: "answer".to_owned(),
            label: "Answer".to_owned(),
            input: ComponentInput::Code,
            required: true,
            value: None,
        }],
        submit: submit.to_owned(),
    }
}

fn answer(value: &str) -> Vec<(String, String)> {
    vec![("answer".to_owned(), value.to_owned())]
}

fn kept(decision: &StepDecision) -> StringMap {
    match decision {
        StepDecision::Challenge { state, .. } | StepDecision::Failed { state, .. } => state.clone(),
        _ => StringMap::new(),
    }
}

#[tokio::test]
async fn components_ask_keep_their_state_and_decide_the_answer() {
    let runtime = Runtime::new(limits()).unwrap();
    let step = step(&runtime).await;
    let login = Login::new();
    let settings = settings(&[("answer", RIGHT)]);
    let english = [Locale::parse("en").unwrap()];
    let asked = step
        .authenticate(login.call(&settings, &english, &StringMap::new()))
        .await
        .unwrap();
    let state = kept(&asked);
    let asked_by = login.user.id.to_string();
    assert_eq!(
        asked,
        StepDecision::Challenge {
            page: page("Confirm it is you", None, "Confirm"),
            state: crate::support::settings(&[("asked", &asked_by), ("tries", "0")]),
        }
    );

    let wrong = step
        .action(login.call(&settings, &english, &state), &answer("red"))
        .await
        .unwrap();
    assert!(
        matches!(&wrong, StepDecision::Failed { page: shown, .. }
            if *shown == page("Confirm it is you", Some("Wrong answer"), "Confirm")),
        "{wrong:?}"
    );
    let twice = step
        .action(
            login.call(&settings, &english, &kept(&wrong)),
            &answer("red"),
        )
        .await
        .unwrap();
    let thrice = step
        .action(
            login.call(&settings, &english, &kept(&twice)),
            &answer("red"),
        )
        .await
        .unwrap();
    assert_eq!(thrice, StepDecision::Denied, "three tries at most");

    let right = step
        .action(login.call(&settings, &english, &state), &answer(RIGHT))
        .await
        .unwrap();
    assert_eq!(right, StepDecision::Success);
}

#[tokio::test]
async fn pages_come_in_the_locale_asked_for() {
    let runtime = Runtime::new(limits()).unwrap();
    let step = step(&runtime).await;
    let login = Login::new();
    let settings = settings(&[("answer", RIGHT)]);
    let polish = [Locale::parse("pl").unwrap(), Locale::parse("en").unwrap()];
    let asked = step
        .authenticate(login.call(&settings, &polish, &StringMap::new()))
        .await
        .unwrap();
    assert!(
        matches!(&asked, StepDecision::Challenge { page: shown, .. }
            if *shown == page("Potwierdź, że to ty", None, "Potwierdź")),
        "{asked:?}"
    );
}

#[tokio::test]
async fn components_skip_deny_or_fail_by_their_settings() {
    let runtime = Runtime::new(limits()).unwrap();
    let step = step(&runtime).await;
    let login = Login::new();
    let decide = |mode: &'static str| {
        let step = &step;
        let login = &login;
        async move {
            let settings = settings(&[("answer", RIGHT), ("mode", mode)]);
            step.authenticate(login.call(&settings, &[], &StringMap::new()))
                .await
        }
    };
    assert_eq!(decide("skip").await.unwrap(), StepDecision::Attempted);
    assert_eq!(decide("deny").await.unwrap(), StepDecision::Denied);
    let failed = decide("fail").await.unwrap_err();
    assert!(failed.to_string().contains("unavailable"), "{failed}");

    let lost = step
        .action(
            login.call(&settings(&[("answer", RIGHT)]), &[], &StringMap::new()),
            &answer(RIGHT),
        )
        .await
        .unwrap_err();
    assert!(lost.to_string().contains("the state was lost"), "{lost}");

    let tokened = [
        answer(RIGHT),
        vec![("form_token".to_owned(), "t".to_owned())],
    ]
    .concat();
    let leaked = step
        .action(
            login.call(&settings(&[("answer", RIGHT)]), &[], &StringMap::new()),
            &tokened,
        )
        .await
        .unwrap_err();
    assert!(leaked.to_string().contains("form token"), "{leaked}");
}

#[tokio::test]
async fn settings_are_checked_against_the_usage_schema() {
    let runtime = Runtime::new(limits()).unwrap();
    let step = step(&runtime).await;
    assert!(
        step.check_settings(Some(&settings(&[("answer", RIGHT)])))
            .is_ok()
    );
    assert!(step.check_settings(None).is_err(), "the answer is required");
    assert!(
        step.check_settings(Some(&settings(&[("answer", RIGHT), ("mode", "guess")])))
            .is_err()
    );
}
