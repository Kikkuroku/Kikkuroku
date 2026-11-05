use axum::Json;
use kc_core::PasswordSubject;

use super::passwords::verdict;
use super::realm_route;
use crate::api::{Api, Doc, post};
use crate::error::AdminError;
use crate::extract::Body;
use crate::representation::{PasswordPolicyCheck, PasswordVerdict};
use crate::request::{AdminRequest, QueryUsers};
use crate::vocabulary::{segment, settings, tag};

pub(super) fn routes() -> Api {
    Api::new(tag::SETTINGS).route(
        &realm_route(&[
            segment::SETTINGS,
            settings::PASSWORD_POLICY,
            segment::VALIDATE,
        ]),
        post(
            validate,
            Doc::new(
                "Check a password against the password policy for a login, which no account \
                 need have, without setting it",
            )
            .body::<PasswordPolicyCheck>()
            .ok::<PasswordVerdict>(),
        ),
    )
}

/// Checks a password for the login the request names, or for nobody: the rules about the login
/// see it, those about an account's e-mail address and history stay unchecked. The login is not
/// looked up, so the answer tells nothing about which accounts exist.
async fn validate(
    request: AdminRequest<QueryUsers>,
    Body(body): Body<PasswordPolicyCheck>,
) -> Result<Json<PasswordVerdict>, AdminError> {
    let subject = body
        .login()
        .map_or(PasswordSubject::Nobody, PasswordSubject::Login);
    let verdict = verdict(&request.realm, body.password.expose(), subject);
    request.close().await?;
    Ok(Json(verdict))
}
