use axum::Json;
use futures::{TryStreamExt, stream};
use kc_model::validation::Refused;
use kc_model::{FieldPath, Invalid};

use super::realm_route;
use crate::api::{Api, Doc, Requirement, post};
use crate::auth::{AdminTarget, step_up};
use crate::error::{AdminError, AdminErrorKind};
use crate::extract::Body;
use crate::representation::{PermissionCheck, PermissionCheckResult};
use crate::request::{AdminRequest, Caller, allowed};
use crate::violation::Refusal;
use crate::vocabulary::{field, limit, segment, tag};

pub(super) fn routes() -> Api {
    Api::new(tag::PERMISSIONS).route(
        &realm_route(&[segment::PERMISSION_CHECKS]),
        post(
            check,
            Doc::new(
                "Whether the caller may perform operations of this API, decided as the \
                 operations decide before running, without running them",
            )
            .body::<Vec<PermissionCheck>>()
            .ok::<Vec<PermissionCheckResult>>(),
        ),
    )
}

/// One answer per check, in their order. Each decides what the operation decides before it
/// runs: the caller's roles or fine-grained permissions, the guards on its target and the
/// step-up; what an operation decides from its body (which role a grant hands out) is decided
/// by the operation itself.
async fn check(
    request: AdminRequest<Caller>,
    Body(checks): Body<Vec<PermissionCheck>>,
) -> Result<Json<Vec<PermissionCheckResult>>, AdminError> {
    let requirements = requirements(&request, &checks)?;
    let scope = AdminTarget::Realm(request.context());
    let results = stream::iter(checks.iter().zip(requirements).map(Ok))
        .and_then(|(check, requirement)| decide(&request, scope, check, requirement))
        .try_collect()
        .await?;
    request.close().await?;
    Ok(Json(results))
}

/// The requirement of each check's operation; a field error for each unknown one.
fn requirements(
    request: &AdminRequest<Caller>,
    checks: &[PermissionCheck],
) -> Result<Vec<Requirement>, AdminError> {
    if checks.len() > limit::PERMISSION_CHECKS {
        return Err(AdminError::validation(vec![Refused::new(
            FieldPath::root(),
            Invalid::TooLong {
                max: limit::PERMISSION_CHECKS,
            },
        )]));
    }
    let (known, unknown): (Vec<_>, Vec<_>) = checks
        .iter()
        .enumerate()
        .map(|(index, check)| {
            request
                .state
                .operations()
                .get(&check.operation)
                .ok_or_else(|| {
                    Refused::new(
                        FieldPath::root().index(index).at(field::OPERATION),
                        Refusal::UnknownOperation,
                    )
                })
        })
        .partition(Result::is_ok);
    if unknown.is_empty() {
        Ok(known.into_iter().filter_map(Result::ok).collect())
    } else {
        Err(AdminError::validation(
            unknown.into_iter().filter_map(Result::err).collect(),
        ))
    }
}

async fn decide(
    request: &AdminRequest<Caller>,
    scope: AdminTarget,
    check: &PermissionCheck,
    requirement: Requirement,
) -> Result<PermissionCheckResult, AdminError> {
    match admitted(request, scope, check, requirement).await {
        Err(failure)
            if matches!(
                failure.kind(),
                AdminErrorKind::Unavailable | AdminErrorKind::Internal
            ) =>
        {
            Err(failure)
        }
        decided => Ok(PermissionCheckResult::of(decided)),
    }
}

async fn admitted(
    request: &AdminRequest<Caller>,
    scope: AdminTarget,
    check: &PermissionCheck,
    requirement: Requirement,
) -> Result<(), AdminError> {
    let targets = requirement
        .targets
        .iter()
        .map(|target| target.resolve(scope, &check.target))
        .collect::<Result<Vec<_>, _>>()?;
    let also = requirement
        .also
        .iter()
        .map(|(action, target)| Ok((*action, target.resolve(scope, &check.target)?)))
        .collect::<Result<Vec<_>, AdminError>>()?;
    allowed(
        &request.state,
        request.tx.as_ref(),
        &request.actor,
        requirement.actions,
        &targets,
        request.now,
    )
    .await?;
    step_up::check(&request.actor, requirement.actions)?;
    stream::iter(also.into_iter().map(Ok))
        .try_for_each(|(action, target)| async move { request.require(&[action], target).await })
        .await
}
