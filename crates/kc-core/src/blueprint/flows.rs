use kc_model::realm::FlowBindings;
use kc_model::vocabulary::authenticator::{self as auth, config};
use kc_model::vocabulary::{config_value, credential_type, flow};
use kc_model::{
    Alias, AuthenticationFlow, AuthenticationFlowId, FlowKind, FlowStep, FlowStepId, ProviderId,
    RealmContext, Requirement, StepAction, StringMap, SubFlow,
};

use Requirement::{Alternative, Conditional, Disabled, Required};
use Step::{Authenticator, Configured, Sub};

use super::derivation_name;
use crate::vocabulary::{id_namespace, separator, sub_flow};

enum Step {
    Authenticator(&'static str, Requirement),
    Configured(
        &'static str,
        Requirement,
        &'static [(&'static str, &'static str)],
    ),
    Sub(&'static str, Option<&'static str>, Requirement, Vec<Step>),
}

pub(super) struct BuiltInFlows {
    pub(super) flows: Vec<AuthenticationFlow>,
    pub(super) bindings: FlowBindings,
}

pub(super) fn built_in_flows(realm: RealmContext) -> BuiltInFlows {
    let define = |alias: &str, kind: FlowKind, steps: Vec<Step>| {
        let id = AuthenticationFlowId::derived(
            realm.realm_id(),
            &derivation_name(id_namespace::FLOW, alias),
        );
        AuthenticationFlow::new(
            id,
            realm,
            Alias::parse(alias).expect("built-in flow aliases are valid"),
            kind,
        )
        .with_steps(build(id, alias, steps))
        .built_in()
    };
    let browser = define(flow::BROWSER, FlowKind::User, browser());
    let registration = define(flow::REGISTRATION, FlowKind::User, registration());
    let reset_credentials = define(flow::RESET_CREDENTIALS, FlowKind::User, reset_credentials());
    let clients = define(flow::CLIENTS, FlowKind::Client, clients());
    let bindings = FlowBindings {
        browser: Some(browser.id),
        registration: Some(registration.id),
        reset_credentials: Some(reset_credentials.id),
        client_authentication: Some(clients.id),
        first_broker_login: None,
    };
    BuiltInFlows {
        flows: vec![browser, registration, reset_credentials, clients],
        bindings,
    }
}

fn build(flow: AuthenticationFlowId, path: &str, steps: Vec<Step>) -> Vec<FlowStep> {
    steps
        .into_iter()
        .map(|step| {
            let (name, requirement, action) = match step {
                Authenticator(provider, requirement) => {
                    (provider, requirement, authenticator(provider, None))
                }
                Configured(provider, requirement, config) => {
                    let config = config
                        .iter()
                        .map(|&(k, v)| (k.to_owned(), v.to_owned()))
                        .collect::<StringMap>();
                    (provider, requirement, authenticator(provider, Some(config)))
                }
                Sub(name, form, requirement, children) => {
                    let sub_flow =
                        SubFlow::new(name, build(flow, &step_path(path, name), children));
                    let sub_flow = form
                        .map(provider)
                        .into_iter()
                        .fold(sub_flow, SubFlow::rendered_by);
                    (name, requirement, StepAction::SubFlow(sub_flow))
                }
            };
            FlowStep::new(
                FlowStepId::derived(flow, &step_path(path, name)),
                requirement,
                action,
            )
        })
        .collect()
}

fn step_path(parent: &str, name: &str) -> String {
    [parent, separator::STEP_PATH, name].concat()
}

fn provider(id: &str) -> ProviderId {
    ProviderId::parse(id).expect("built-in provider ids are valid")
}

fn authenticator(id: &str, config: Option<StringMap>) -> StepAction {
    StepAction::Authenticator {
        provider: provider(id),
        config,
    }
}

fn browser() -> Vec<Step> {
    vec![
        Authenticator(auth::COOKIE, Alternative),
        Authenticator(auth::IDENTITY_PROVIDER_REDIRECTOR, Alternative),
        Sub(
            sub_flow::ORGANIZATION,
            None,
            Alternative,
            vec![Sub(
                sub_flow::CONDITIONAL_ORGANIZATION,
                None,
                Conditional,
                vec![
                    Authenticator(auth::CONDITIONAL_USER_CONFIGURED, Required),
                    Authenticator(auth::ORGANIZATION, Alternative),
                ],
            )],
        ),
        Sub(
            sub_flow::FORMS,
            None,
            Alternative,
            vec![
                Authenticator(auth::USERNAME_PASSWORD_FORM, Required),
                Sub(
                    sub_flow::CONDITIONAL_SECOND_FACTOR,
                    None,
                    Conditional,
                    vec![
                        Authenticator(auth::CONDITIONAL_USER_CONFIGURED, Required),
                        Configured(
                            auth::CONDITIONAL_CREDENTIAL,
                            Required,
                            &[
                                (config::CREDENTIALS, credential_type::PASSKEY),
                                (config::INCLUDED, config_value::FALSE),
                            ],
                        ),
                        Authenticator(auth::OTP_FORM, Alternative),
                        Authenticator(auth::WEBAUTHN, Disabled),
                        Authenticator(auth::RECOVERY_CODE_FORM, Disabled),
                    ],
                ),
            ],
        ),
    ]
}

fn registration() -> Vec<Step> {
    vec![Sub(
        sub_flow::REGISTRATION_FORM,
        Some(auth::REGISTRATION_PAGE_FORM),
        Required,
        vec![
            Authenticator(auth::REGISTRATION_USER_CREATION, Required),
            Authenticator(auth::REGISTRATION_PASSWORD, Required),
            Authenticator(auth::REGISTRATION_RECAPTCHA, Disabled),
            Authenticator(auth::REGISTRATION_TERMS_AND_CONDITIONS, Disabled),
        ],
    )]
}

fn reset_credentials() -> Vec<Step> {
    vec![
        Authenticator(auth::RESET_CREDENTIALS_CHOOSE_USER, Required),
        Authenticator(auth::RESET_CREDENTIAL_EMAIL, Required),
        Authenticator(auth::RESET_PASSWORD, Required),
        Sub(
            sub_flow::CONDITIONAL_OTP,
            None,
            Conditional,
            vec![
                Authenticator(auth::CONDITIONAL_USER_CONFIGURED, Required),
                Authenticator(auth::RESET_OTP, Required),
            ],
        ),
    ]
}

fn clients() -> Vec<Step> {
    vec![
        Authenticator(auth::CLIENT_SECRET, Alternative),
        Authenticator(auth::CLIENT_JWT, Alternative),
    ]
}
