use kc_model::realm::FlowBindings;
use kc_model::{
    Alias, AuthenticationFlow, AuthenticationFlowId, FlowKind, FlowStep, FlowStepId, ProviderId,
    RealmContext, Requirement, StepAction, StringMap, SubFlow,
};

use Requirement::{Alternative, Conditional, Disabled, Required};
use Step::{Authenticator, Configured, Sub};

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
    let flow = |alias: &str, kind: FlowKind, steps: Vec<Step>| {
        let id = AuthenticationFlowId::derived(realm.realm_id(), &format!("flow:{alias}"));
        AuthenticationFlow::new(
            id,
            realm,
            Alias::parse(alias).expect("built-in flow aliases are valid"),
            kind,
        )
        .with_steps(build(id, alias, steps))
        .built_in()
    };
    let browser = flow("browser", FlowKind::User, browser());
    let registration = flow("registration", FlowKind::User, registration());
    let reset_credentials = flow("reset-credentials", FlowKind::User, reset_credentials());
    let clients = flow("clients", FlowKind::Client, clients());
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
                        SubFlow::new(name, build(flow, &format!("{path}/{name}"), children));
                    let sub_flow = form
                        .map(provider)
                        .into_iter()
                        .fold(sub_flow, SubFlow::rendered_by);
                    (name, requirement, StepAction::SubFlow(sub_flow))
                }
            };
            FlowStep::new(
                FlowStepId::derived(flow, &format!("{path}/{name}")),
                requirement,
                action,
            )
        })
        .collect()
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
        Authenticator("auth-cookie", Alternative),
        Authenticator("identity-provider-redirector", Alternative),
        Sub(
            "organization",
            None,
            Alternative,
            vec![Sub(
                "conditional organization",
                None,
                Conditional,
                vec![
                    Authenticator("conditional-user-configured", Required),
                    Authenticator("organization", Alternative),
                ],
            )],
        ),
        Sub(
            "forms",
            None,
            Alternative,
            vec![
                Authenticator("auth-username-password-form", Required),
                Sub(
                    "conditional 2fa",
                    None,
                    Conditional,
                    vec![
                        Authenticator("conditional-user-configured", Required),
                        Configured(
                            "conditional-credential",
                            Required,
                            &[("credentials", "passkey"), ("included", "false")],
                        ),
                        Authenticator("auth-otp-form", Alternative),
                        Authenticator("webauthn-authenticator", Disabled),
                        Authenticator("auth-recovery-authn-code-form", Disabled),
                    ],
                ),
            ],
        ),
    ]
}

fn registration() -> Vec<Step> {
    vec![Sub(
        "registration form",
        Some("registration-page-form"),
        Required,
        vec![
            Authenticator("registration-user-creation", Required),
            Authenticator("registration-password-action", Required),
            Authenticator("registration-recaptcha-action", Disabled),
            Authenticator("registration-terms-and-conditions", Disabled),
        ],
    )]
}

fn reset_credentials() -> Vec<Step> {
    vec![
        Authenticator("reset-credentials-choose-user", Required),
        Authenticator("reset-credential-email", Required),
        Authenticator("reset-password", Required),
        Sub(
            "conditional otp",
            None,
            Conditional,
            vec![
                Authenticator("conditional-user-configured", Required),
                Authenticator("reset-otp", Required),
            ],
        ),
    ]
}

fn clients() -> Vec<Step> {
    vec![
        Authenticator("client-secret", Alternative),
        Authenticator("client-jwt", Alternative),
    ]
}
