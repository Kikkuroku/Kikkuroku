use kc_model::realm::FlowBindings;
use kc_model::vocabulary::authenticator::update_profile;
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
    let browser = define(realm, flow::BROWSER, FlowKind::User, browser());
    let registration = define(realm, flow::REGISTRATION, FlowKind::User, registration());
    let reset_credentials = define(
        realm,
        flow::RESET_CREDENTIALS,
        FlowKind::User,
        reset_credentials(),
    );
    let clients = define(realm, flow::CLIENTS, FlowKind::Client, clients());
    let first_broker_login = first_broker_login_flow(realm);
    let bindings = FlowBindings {
        browser: Some(browser.id),
        registration: Some(registration.id),
        reset_credentials: Some(reset_credentials.id),
        client_authentication: Some(clients.id),
        first_broker_login: Some(first_broker_login.id),
    };
    BuiltInFlows {
        flows: vec![
            browser,
            registration,
            reset_credentials,
            clients,
            first_broker_login,
        ],
        bindings,
    }
}

/// The built-in flow for identities a provider vouches for that no account is linked to yet:
/// the user reviews the profile when something is missing; a new account is created unless
/// one has the same e-mail or username, which is linked without asking only for a trusted,
/// verified e-mail, else after its owner confirms the link and proves the account theirs by
/// e-mail or by signing in.
pub fn first_broker_login_flow(realm: RealmContext) -> AuthenticationFlow {
    define(
        realm,
        flow::FIRST_BROKER_LOGIN,
        FlowKind::User,
        first_broker_login(),
    )
}

fn define(
    realm: RealmContext,
    alias: &'static str,
    kind: FlowKind,
    steps: Vec<Step>,
) -> AuthenticationFlow {
    let id = AuthenticationFlowId::derived(
        realm.realm_id(),
        &derivation_name(id_namespace::FLOW, alias),
    );
    AuthenticationFlow::new(id, realm, Alias::from_builtin(alias), kind)
        .with_steps(build(id, alias, steps))
        .built_in()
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

fn provider(id: &'static str) -> ProviderId {
    ProviderId::from_builtin(id)
}

fn authenticator(id: &'static str, config: Option<StringMap>) -> StepAction {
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
            vec![Authenticator(auth::ORGANIZATION, Alternative)],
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
            Authenticator(auth::REGISTRATION_HUMAN_CHECK, Disabled),
            Authenticator(auth::REGISTRATION_TERMS_AND_CONDITIONS, Disabled),
        ],
    )]
}

fn reset_credentials() -> Vec<Step> {
    vec![
        Authenticator(auth::HUMAN_CHECK, Disabled),
        Authenticator(auth::RESET_CREDENTIALS_CHOOSE_USER, Required),
        Authenticator(auth::RESET_CREDENTIAL_EMAIL, Required),
        Sub(
            sub_flow::CONDITIONAL_SECOND_FACTOR,
            None,
            Conditional,
            vec![
                Authenticator(auth::CONDITIONAL_USER_CONFIGURED, Required),
                Authenticator(auth::OTP_FORM, Alternative),
                Authenticator(auth::WEBAUTHN, Alternative),
                Authenticator(auth::RECOVERY_CODE_FORM, Alternative),
            ],
        ),
        Authenticator(auth::RESET_PASSWORD, Required),
    ]
}

fn first_broker_login() -> Vec<Step> {
    vec![
        Configured(
            auth::IDP_REVIEW_PROFILE,
            Required,
            &[(config::UPDATE_PROFILE, update_profile::MISSING)],
        ),
        Sub(
            sub_flow::USER_CREATION_OR_LINKING,
            None,
            Required,
            vec![
                Authenticator(auth::IDP_CREATE_USER_IF_UNIQUE, Alternative),
                Authenticator(auth::IDP_AUTO_LINK, Alternative),
                Sub(
                    sub_flow::EXISTING_ACCOUNT,
                    None,
                    Alternative,
                    vec![
                        Authenticator(auth::IDP_CONFIRM_LINK, Required),
                        Sub(
                            sub_flow::ACCOUNT_VERIFICATION,
                            None,
                            Required,
                            vec![
                                Authenticator(auth::IDP_EMAIL_VERIFICATION, Alternative),
                                Sub(
                                    sub_flow::REAUTHENTICATION,
                                    None,
                                    Alternative,
                                    vec![
                                        Authenticator(auth::PASSWORD_FORM, Required),
                                        Sub(
                                            sub_flow::CONDITIONAL_OTP,
                                            None,
                                            Conditional,
                                            vec![
                                                Authenticator(
                                                    auth::CONDITIONAL_USER_CONFIGURED,
                                                    Required,
                                                ),
                                                Authenticator(auth::OTP_FORM, Required),
                                            ],
                                        ),
                                    ],
                                ),
                            ],
                        ),
                    ],
                ),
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
