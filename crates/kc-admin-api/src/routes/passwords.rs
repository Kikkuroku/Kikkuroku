use axum::Json;
use axum::http::StatusCode;
use kc_core::{
    ChosenBy, PasswordChange, PasswordSubject, PolicyViolation, UncheckedRule, change_password,
    check_password,
};
use kc_federation::{FederationErrorKind, PasswordHandling};
use kc_model::validation::{Refusals, Refused};
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{AdminResource, Alias, Invalid, Realm, User, UserId};

use super::users::{self, UserPath, user_route};
use crate::api::{Api, Doc, post, put};
use crate::error::AdminError;
use crate::extract::{Body, Ids};
use crate::representation::{PasswordCheck, PasswordHashImport, PasswordReset, PasswordVerdict};
use crate::request::{AdminRequest, Change, ManageUser};
use crate::violation::Refusal;
use crate::vocabulary::{field, segment, tag};

pub(super) fn routes() -> Api {
    Api::new(tag::CREDENTIALS)
        .route(
            &user_route(&[segment::PASSWORD]),
            put(
                set_password,
                Doc::new("Set the user's password, checked against the password policy")
                    .body::<PasswordReset>()
                    .no_content(),
            ),
        )
        .route(
            &user_route(&[segment::PASSWORD_HASH]),
            put(
                import_password_hash,
                Doc::new("Set a password hashed elsewhere")
                    .body::<PasswordHashImport>()
                    .no_content(),
            ),
        )
        .route(
            &user_route(&[segment::PASSWORD, segment::VALIDATE]),
            post(
                validate_password,
                Doc::new("Check a password against the password policy without setting it")
                    .body::<PasswordCheck>()
                    .ok::<PasswordVerdict>(),
            ),
        )
}

/// Checks a password against the realm's password policy for the user without setting it.
/// Authorized like setting the password, before the user is looked up.
async fn validate_password(
    request: AdminRequest<ManageUser>,
    Ids(path): Ids<UserPath>,
    Body(body): Body<PasswordCheck>,
) -> Result<Json<PasswordVerdict>, AdminError> {
    let user = password_owner(&request, path.user).await?;
    let verdict = verdict(
        &request.realm,
        body.password.expose(),
        PasswordSubject::Account(&user),
    );
    request.close().await?;
    Ok(Json(verdict))
}

/// What the realm's password policy makes of `password` for `subject`.
pub(super) fn verdict(
    realm: &Realm,
    password: &str,
    subject: PasswordSubject<'_>,
) -> PasswordVerdict {
    let (refusals, unchecked) = checked(realm, password, subject);
    PasswordVerdict {
        violations: refusals.iter().map(Into::into).collect(),
        unchecked: unchecked.into_iter().map(Into::into).collect(),
    }
}

/// Every way `password` breaks the realm's password policy for `subject`, an empty password
/// included, and the rules the check leaves undecided.
fn checked(
    realm: &Realm,
    password: &str,
    subject: PasswordSubject<'_>,
) -> (Refusals, Vec<UncheckedRule>) {
    let checked = check_password(&realm.credentials.password, password, subject);
    let refusals = password
        .is_empty()
        .then(|| Refused::new(field::PASSWORD, Refusal::MissingPassword))
        .into_iter()
        .chain(checked.violations.into_iter().map(violation_error))
        .collect();
    (refusals, checked.unchecked)
}

/// Replaces the user's password after checking it against the realm's password policy. A
/// temporary password must be changed at the next login.
async fn set_password(
    request: AdminRequest<ManageUser>,
    Ids(path): Ids<UserPath>,
    Body(body): Body<PasswordReset>,
) -> Result<StatusCode, AdminError> {
    let user = password_owner(&request, path.user).await?;
    let password = body.password.expose();
    if password.is_empty() {
        return Err(AdminError::validation(vec![Refused::new(
            field::PASSWORD,
            Refusal::MissingPassword,
        )]));
    }
    match users::locked(&request, &user).await?.password {
        PasswordHandling::Locked => {
            return Err(AdminError::conflict(&Refusal::FederatedPassword));
        }
        PasswordHandling::Provider => {
            let stored = with_update_password(user.clone(), body.temporary);
            provider_password(&request, &stored, password).await?;
            return Box::pin(password_changed(
                request,
                user,
                body.temporary,
                segment::PASSWORD,
            ))
            .await;
        }
        PasswordHandling::Realm => {}
    }
    let change = PasswordChange {
        policy: &request.realm.credentials.password,
        chosen_by: ChosenBy::Administrator,
        hashing: request.state.hashing(),
        verifiers: request.state.verifiers(),
        breaches: request.state.breaches(),
        now: request.now,
    };
    change_password(request.tx.as_ref(), &user, password, change)
        .await
        .map_err(AdminError::from)?
        .map_err(|violations| {
            AdminError::validation(violations.into_iter().map(violation_error).collect())
        })?;
    Box::pin(password_changed(
        request,
        user,
        body.temporary,
        segment::PASSWORD,
    ))
    .await
}

/// Makes a password hashed elsewhere the user's password. Only hashes a built-in verifier can
/// check are taken; the password policy cannot look into them.
async fn import_password_hash(
    request: AdminRequest<ManageUser>,
    Ids(path): Ids<UserPath>,
    Body(body): Body<PasswordHashImport>,
) -> Result<StatusCode, AdminError> {
    let user = password_owner(&request, path.user).await?;
    if users::locked(&request, &user).await?.password != PasswordHandling::Realm {
        return Err(AdminError::conflict(&Refusal::FederatedPassword));
    }
    if !request.state.verifiers().accepts(&body.hash) {
        return Err(AdminError::validation(vec![Refused::new(
            field::HASH,
            Refusal::UnsupportedPasswordHash,
        )]));
    }
    kc_core::import_password_hash(
        request.tx.as_ref(),
        &user,
        body.hash,
        &request.realm.credentials.password,
        request.now,
    )
    .await?;
    Box::pin(password_changed(
        request,
        user,
        body.temporary,
        segment::PASSWORD_HASH,
    ))
    .await
}

/// Writes `password` to the writable provider of `user` once the realm's policy accepts it;
/// a password the directory refuses is a field error.
async fn provider_password(
    request: &AdminRequest<ManageUser>,
    user: &User,
    password: &str,
) -> Result<(), AdminError> {
    let (violations, _) = checked(&request.realm, password, PasswordSubject::Account(user));
    if !violations.is_empty() {
        return Err(AdminError::validation(violations));
    }
    request
        .state
        .federations()
        .write_password(request.tx.as_ref(), &request.realm, user, password)
        .await
        .map_err(|err| match err.kind() {
            FederationErrorKind::Refused => {
                tracing::warn!(error = %err, "user federation provider refused a password");
                AdminError::validation(vec![Refused::new(
                    field::PASSWORD,
                    Invalid::Malformed {
                        reason: users::federation_detail::REFUSED.to_owned(),
                    },
                )])
            }
            _ => users::federation_error(&err),
        })
}

/// The user whose password is set; service accounts have none.
async fn password_owner(
    request: &AdminRequest<ManageUser>,
    id: UserId,
) -> Result<User, AdminError> {
    let user = users::find(request, id).await?;
    if user.is_service_account() {
        return Err(AdminError::conflict(&Refusal::ServiceAccount));
    }
    Ok(user)
}

/// Commits a new password of `user`, recorded as an action on `resource` below the user.
async fn password_changed(
    request: AdminRequest<ManageUser>,
    user: User,
    temporary: bool,
    resource: &str,
) -> Result<StatusCode, AdminError> {
    let id = user.id.to_string();
    request
        .tx
        .users()
        .update(with_update_password(user, temporary))
        .await?;
    let change = Change::action(AdminResource::User, &[segment::USERS, &id, resource]);
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `user` asked to change a temporary password at the next login, and no longer asked otherwise.
fn with_update_password(user: User, temporary: bool) -> User {
    let update_password = update_password();
    let required_actions = user
        .required_actions
        .iter()
        .filter(|action| **action != update_password)
        .cloned()
        .chain(temporary.then(|| update_password.clone()))
        .collect();
    User {
        required_actions,
        ..user
    }
}

fn update_password() -> Alias {
    Alias::from_builtin(UPDATE_PASSWORD)
}

fn violation_error(violation: PolicyViolation) -> Refused {
    Refused::new(field::PASSWORD, violation)
}
