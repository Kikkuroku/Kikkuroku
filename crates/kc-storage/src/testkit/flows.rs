use kc_model::realm::FlowBindings;
use kc_model::vocabulary::authenticator::{COOKIE, OTP_FORM, USERNAME_PASSWORD_FORM};
use kc_model::vocabulary::flow::{BROWSER, CLIENTS};
use kc_model::vocabulary::required_action::{TERMS_AND_CONDITIONS, UPDATE_PASSWORD, VERIFY_EMAIL};
use kc_model::{
    AuthenticationFlow, AuthenticationFlowId, Client, FlowKind, FlowStep, FlowStepId,
    IdentityProvider, Realm, RequiredAction, RequiredActionId, Requirement, StepAction, StringMap,
    SubFlow,
};

use super::{Fixture, assert_kind, parse};
use crate::{ErrorKind, Store};

fn flow(f: &Fixture, alias: &str) -> AuthenticationFlow {
    AuthenticationFlow::new(
        AuthenticationFlowId::generate(),
        f.realm,
        parse(alias),
        FlowKind::User,
    )
}

fn step(requirement: Requirement, provider: &str) -> FlowStep {
    FlowStep::authenticator(FlowStepId::generate(), requirement, parse(provider))
}

pub async fn authentication_flows(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let flows = tx.authentication_flows();

    let otp = FlowStep::new(
        FlowStepId::generate(),
        Requirement::Required,
        StepAction::Authenticator {
            provider: parse(OTP_FORM),
            config: Some(StringMap::from([(
                "otp.policy".to_owned(),
                "strict".to_owned(),
            )])),
        },
    );
    let forms = SubFlow::new(
        "forms",
        [step(Requirement::Required, USERNAME_PASSWORD_FORM), otp],
    );
    let browser = flows
        .create(flow(&f, BROWSER).with_steps([
            step(Requirement::Alternative, COOKIE),
            FlowStep::sub_flow(FlowStepId::generate(), Requirement::Alternative, forms),
        ]))
        .await
        .unwrap();
    let clients = flows
        .create(AuthenticationFlow {
            kind: FlowKind::Client,
            ..flow(&f, CLIENTS)
        })
        .await
        .unwrap();
    assert_kind(flows.create(flow(&f, BROWSER)).await, ErrorKind::Duplicate);
    assert_eq!(
        flows.get_by_alias(f.realm, &parse(BROWSER)).await.unwrap(),
        Some(browser.clone())
    );
    let aliases: Vec<String> = flows
        .list(f.realm)
        .await
        .unwrap()
        .into_iter()
        .map(|fl| fl.alias.into())
        .collect();
    assert_eq!(aliases, [BROWSER, CLIENTS]);
    let renamed = flows
        .update(AuthenticationFlow {
            description: Some("default".into()),
            ..browser.clone()
        })
        .await
        .unwrap();
    assert_eq!(renamed.description.as_deref(), Some("default"));

    let realm = tx.realms().get(f.realm).await.unwrap().unwrap();
    let bound = tx
        .realms()
        .update(Realm {
            flows: FlowBindings {
                browser: Some(browser.id),
                ..FlowBindings::default()
            },
            ..realm
        })
        .await
        .unwrap();
    assert_kind(
        flows.delete(f.realm, browser.id).await,
        ErrorKind::Constraint,
    );
    tx.realms()
        .update(Realm {
            flows: FlowBindings::default(),
            ..bound
        })
        .await
        .unwrap();

    let client = tx
        .clients()
        .create(Client {
            browser_flow: Some(browser.id),
            ..f.client("app")
        })
        .await
        .unwrap();
    assert_kind(
        flows.delete(f.realm, browser.id).await,
        ErrorKind::Constraint,
    );
    tx.clients()
        .update(Client {
            browser_flow: None,
            ..client
        })
        .await
        .unwrap();

    let provider = tx
        .identity_providers()
        .create(IdentityProvider {
            first_broker_login_flow: Some(clients.id),
            ..f.provider("google")
        })
        .await
        .unwrap();
    assert_kind(
        flows.delete(f.realm, clients.id).await,
        ErrorKind::Constraint,
    );
    tx.identity_providers()
        .update(IdentityProvider {
            first_broker_login_flow: None,
            ..provider
        })
        .await
        .unwrap();

    assert!(flows.delete(f.realm, browser.id).await.unwrap());
    assert!(flows.delete(f.realm, clients.id).await.unwrap());
    assert!(!flows.delete(f.realm, clients.id).await.unwrap());
}

pub async fn required_actions(store: &dyn Store) {
    let f = Fixture::new(store, "acme").await;
    let tx = f.tx(store).await;
    let actions = tx.required_actions();
    let action = |alias: &str, name: &str| {
        RequiredAction::new(
            RequiredActionId::generate(),
            f.realm,
            parse(alias),
            name,
            parse(alias),
        )
    };

    let verify = actions
        .create(action(VERIFY_EMAIL, "Verify Email").with_priority(50))
        .await
        .unwrap();
    actions
        .create(action(UPDATE_PASSWORD, "Update Password").with_priority(30))
        .await
        .unwrap();
    actions
        .create(
            action(TERMS_AND_CONDITIONS, "Terms")
                .with_priority(30)
                .disabled(),
        )
        .await
        .unwrap();
    assert_kind(
        actions.create(action(VERIFY_EMAIL, "Again")).await,
        ErrorKind::Duplicate,
    );
    let aliases: Vec<String> = actions
        .list(f.realm)
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.alias.into())
        .collect();
    assert_eq!(
        aliases,
        [TERMS_AND_CONDITIONS, UPDATE_PASSWORD, VERIFY_EMAIL]
    );
    assert_eq!(
        actions
            .get_by_alias(f.realm, &parse(VERIFY_EMAIL))
            .await
            .unwrap()
            .map(|a| a.id),
        Some(verify.id)
    );
    let reordered = actions.update(verify.with_priority(10)).await.unwrap();
    assert_eq!(
        actions.list(f.realm).await.unwrap().first().map(|a| a.id),
        Some(reordered.id)
    );
    assert!(actions.delete(f.realm, reordered.id).await.unwrap());
}
