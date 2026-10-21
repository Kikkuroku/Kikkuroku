use kc_model::vocabulary::authenticator;
use kc_model::{
    Alias, AuthenticationFlow, AuthenticationFlowId, FlowKind, FlowStep, FlowStepId, ProviderId,
    RealmContext, Requirement, SubFlow,
};

use crate::vocabulary::reauthentication::{CONDITIONAL_OTP, FLOW, STEP_PATH};

/// The flow the owner of an existing account signs in with before a brokered identity is
/// linked to it: their password, then their one-time code if they have one. The session must
/// already name the account's user.
#[expect(
    clippy::missing_panics_doc,
    reason = "built-in ids and aliases are valid"
)]
pub fn reauthentication_flow(realm: RealmContext) -> AuthenticationFlow {
    let id = AuthenticationFlowId::derived(realm.realm_id(), FLOW);
    let step_id = |name: &str| FlowStepId::derived(id, &[FLOW, STEP_PATH, name].concat());
    let provider = |name: &str| ProviderId::parse(name).expect("built-in provider ids are valid");
    let step =
        |name: &str| FlowStep::authenticator(step_id(name), Requirement::Required, provider(name));
    AuthenticationFlow::new(
        id,
        realm,
        Alias::parse(FLOW).expect("the flow alias is valid"),
        FlowKind::User,
    )
    .with_steps([
        step(authenticator::PASSWORD_FORM),
        FlowStep::sub_flow(
            step_id(CONDITIONAL_OTP),
            Requirement::Conditional,
            SubFlow::new(
                CONDITIONAL_OTP,
                [
                    step(authenticator::CONDITIONAL_USER_CONFIGURED),
                    step(authenticator::OTP_FORM),
                ],
            ),
        ),
    ])
    .built_in()
}
