use std::sync::Arc;

use kc_authn::component::{ActionCall, ActionComponent, ActionDecision};
use kc_model::{Locale, StringMap};
use kc_wasm::{Component, ComponentAction, Runtime};
use serde_json::json;

use crate::authenticator::{FIXTURE, Login};
use crate::support::{limits, settings};

const RIGHT: &str = "blue";

async fn action(runtime: &Arc<Runtime>) -> ComponentAction {
    let bytes = tokio::fs::read(FIXTURE).await.unwrap();
    let component = Component::load(runtime, "test-authenticator", bytes)
        .await
        .unwrap();
    assert!(component.performs_actions() && component.initiated_by_applications());
    ComponentAction::new(Arc::clone(runtime), Arc::new(component), &json!({})).unwrap()
}

fn call<'a>(
    login: &'a Login,
    settings: &'a StringMap,
    locales: &'a [Locale],
    state: &'a StringMap,
) -> ActionCall<'a> {
    ActionCall {
        realm: login.realm,
        settings,
        client: &login.client,
        user: &login.user,
        locales,
        state,
        parameter: Some("v3"),
    }
}

fn answer(value: &str) -> Vec<(String, String)> {
    vec![("answer".to_owned(), value.to_owned())]
}

#[tokio::test]
async fn components_perform_required_actions_with_pages_and_state() {
    let runtime = Runtime::new(limits()).unwrap();
    let action = action(&runtime).await;
    let login = Login::new();
    let asking = settings(&[("answer", RIGHT)]);
    let empty = StringMap::new();
    let polish = [Locale::parse("pl").unwrap()];
    assert!(
        !action
            .triggered(call(&login, &asking, &[], &empty))
            .await
            .unwrap()
    );
    let triggering = settings(&[("answer", RIGHT), ("mode", "trigger")]);
    assert!(
        action
            .triggered(call(&login, &triggering, &[], &empty))
            .await
            .unwrap()
    );

    let asked = action
        .challenge(call(&login, &asking, &polish, &empty))
        .await
        .unwrap();
    let (page, state) = match &asked {
        ActionDecision::Challenge { page, state } => Some((page, state)),
        _ => None,
    }
    .unwrap();
    assert_eq!(page.title, "Potwierdź komunikat");
    assert_eq!(
        page.message.as_deref(),
        Some("v3"),
        "the application's parameter"
    );

    let done = action
        .process(call(&login, &asking, &[], state), &answer(RIGHT))
        .await
        .unwrap();
    assert_eq!(done, ActionDecision::Completed);
    let refused = action
        .process(call(&login, &asking, &[], state), &answer("red"))
        .await
        .unwrap();
    assert_eq!(refused, ActionDecision::Refused);
    let skipping = settings(&[("answer", RIGHT), ("mode", "skip")]);
    let skipped = action
        .process(call(&login, &skipping, &[], state), &answer("red"))
        .await
        .unwrap();
    assert_eq!(skipped, ActionDecision::Skipped);

    let tokened = [
        answer(RIGHT),
        vec![("form_token".to_owned(), "t".to_owned())],
    ]
    .concat();
    let leaked = action
        .process(call(&login, &asking, &[], state), &tokened)
        .await
        .unwrap_err();
    assert!(leaked.to_string().contains("form token"), "{leaked}");
    assert!(
        action.check_settings(&StringMap::new()).is_err(),
        "the answer is required"
    );
}
