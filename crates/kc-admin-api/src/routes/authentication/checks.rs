use kc_authn::{ConfigErrorKind, FlowProblem, StepProblem};
use kc_model::validation::{Refusals, Refused};
use kc_model::{AuthenticationFlow, FieldPath, Invalid};

use crate::error::AdminError;
use crate::request::AdminRequest;
use crate::usage::RealmInstallations;
use crate::violation::Refusal;
use crate::vocabulary::field;

/// `flow` unless its steps name providers neither the server nor the realm's installations
/// offer, misplace them, or configure them as they do not take.
pub(super) async fn checked<P>(
    request: &AdminRequest<P>,
    flow: AuthenticationFlow,
) -> Result<AuthenticationFlow, AdminError> {
    let installations = RealmInstallations {
        tx: request.tx.as_ref(),
        realm: request.context(),
        components: request.state.components(),
    };
    let errors: Refusals = installations
        .with_steps(request.state.authenticators(), &flow.steps)
        .await?
        .check(&flow.steps)
        .iter()
        .map(problem_error)
        .collect();
    if errors.is_empty() {
        Ok(flow)
    } else {
        Err(AdminError::validation(errors))
    }
}

fn problem_error(found: &FlowProblem) -> Refused {
    let step = found.path.iter().fold(FieldPath::root(), |path, index| {
        path.at(field::STEPS).index(*index)
    });
    let (member, refusal) = match &found.problem {
        StepProblem::InvalidConfig(error) => {
            let config = step.at(field::CONFIG);
            let at = error
                .key()
                .map_or_else(|| config.clone(), |key| config.at(key));
            return match error.kind() {
                ConfigErrorKind::Missing => Refused::new(at, Invalid::Required),
                _ => Refused::new(
                    at,
                    Invalid::Malformed {
                        reason: error.to_string(),
                    },
                ),
            };
        }
        StepProblem::UnknownProvider => (field::PROVIDER, Refusal::UnknownProvider),
        StepProblem::FormAsStep => (field::PROVIDER, Refusal::FormAsStep),
        StepProblem::ConditionOutsideConditional => (field::PROVIDER, Refusal::ConditionOutside),
        StepProblem::FormActionOutsideForm => (field::PROVIDER, Refusal::FormActionOutside),
        StepProblem::NotAFormAction => (field::PROVIDER, Refusal::NotAFormAction),
        StepProblem::NotAForm => (field::FORM, Refusal::NotAForm),
    };
    Refused::new(step.at(member), refusal)
}
