use axum::Json;
use axum::http::StatusCode;
use kc_core::{
    PasswordChange, PasswordChangeError, PolicyViolation, change_password, password_violations,
};
use kc_crypto::verifiable_password_hash;
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{AdminResource, Alias, CredentialKind, Realm, User, UserId};

use super::users::{self, UserPath};
use crate::error::{AdminError, FieldError, FieldErrors};
use crate::extract::{Body, Ids};
use crate::representation::{
    CredentialRepresentation, PasswordCheck, PasswordHashImport, PasswordReset, PasswordVerdict,
};
use crate::request::{AdminRequest, Change, ManageUsers, ViewUsers};
use crate::vocabulary::{field, message, segment};

const SERVICE_ACCOUNT: &str = "service accounts have no password";

/// Checks a password against the realm's password policy for the user without setting it.
/// Authorized like setting the password, before the user is looked up.
pub(super) async fn validate_password(
    request: AdminRequest<ManageUsers>,
    Ids(path): Ids<UserPath>,
    Body(body): Body<PasswordCheck>,
) -> Result<Json<PasswordVerdict>, AdminError> {
    let user = password_owner(&request, path.user).await?;
    let violations = policy_errors(&request.realm, &user, body.password.expose());
    request.close().await?;
    Ok(Json(PasswordVerdict { violations }))
}

/// Every way `password` breaks the realm's password policy for `user`.
fn policy_errors(realm: &Realm, user: &User, password: &str) -> FieldErrors {
    password
        .is_empty()
        .then(|| FieldError::new(field::PASSWORD, message::MISSING_PASSWORD))
        .into_iter()
        .chain(
            password_violations(&realm.credentials.password, password, user)
                .into_iter()
                .map(violation_error),
        )
        .collect()
}

/// The user's credentials without their secrets, by kind and then creation time; the password
/// history is internal and left out.
pub(super) async fn list_credentials(
    request: AdminRequest<ViewUsers>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<Vec<CredentialRepresentation>>, AdminError> {
    let user = users::find(&request, path.user).await?;
    let credentials = request
        .tx
        .credentials()
        .list_for_user(request.context(), user.id)
        .await?;
    request.close().await?;
    Ok(Json(
        credentials
            .iter()
            .filter(|credential| credential.kind() != CredentialKind::PasswordHistory)
            .map(CredentialRepresentation::from)
            .collect(),
    ))
}

/// Replaces the user's password after checking it against the realm's password policy. A
/// temporary password must be changed at the next login.
pub(super) async fn set_password(
    request: AdminRequest<ManageUsers>,
    Ids(path): Ids<UserPath>,
    Body(body): Body<PasswordReset>,
) -> Result<StatusCode, AdminError> {
    let user = password_owner(&request, path.user).await?;
    let password = body.password.expose();
    if password.is_empty() {
        return Err(AdminError::validation(vec![FieldError::new(
            field::PASSWORD,
            message::MISSING_PASSWORD,
        )]));
    }
    let change = PasswordChange {
        policy: &request.realm.credentials.password,
        hashing: request.state.hashing(),
        now: request.now,
    };
    change_password(request.tx.as_ref(), &user, password, change)
        .await
        .map_err(change_error)?
        .map_err(|violations| {
            AdminError::validation(violations.into_iter().map(violation_error).collect())
        })?;
    password_changed(request, user, body.temporary, segment::PASSWORD).await
}

/// Makes a password hashed elsewhere the user's password. Only hashes a built-in verifier can
/// check are taken; the password policy cannot look into them.
pub(super) async fn import_password_hash(
    request: AdminRequest<ManageUsers>,
    Ids(path): Ids<UserPath>,
    Body(body): Body<PasswordHashImport>,
) -> Result<StatusCode, AdminError> {
    let user = password_owner(&request, path.user).await?;
    if !verifiable_password_hash(&body.hash) {
        return Err(AdminError::validation(vec![FieldError::new(
            field::HASH,
            message::UNSUPPORTED_PASSWORD_HASH,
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
    password_changed(request, user, body.temporary, segment::PASSWORD_HASH).await
}

/// The user whose password is set; service accounts have none.
async fn password_owner(
    request: &AdminRequest<ManageUsers>,
    id: UserId,
) -> Result<User, AdminError> {
    let user = users::find(request, id).await?;
    if user.is_service_account() {
        return Err(AdminError::conflict(SERVICE_ACCOUNT));
    }
    Ok(user)
}

/// Commits a new password of `user`, recorded as an action on `resource` below the user.
async fn password_changed(
    request: AdminRequest<ManageUsers>,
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

fn change_error(err: PasswordChangeError) -> AdminError {
    match err {
        PasswordChangeError::Storage(err) => err.into(),
        PasswordChangeError::Hashing(err) => err.into(),
    }
}

fn update_password() -> Alias {
    Alias::parse(UPDATE_PASSWORD).expect("built-in required action aliases are valid")
}

fn violation_error(violation: PolicyViolation) -> FieldError {
    FieldError::new(field::PASSWORD, violation.message_key())
        .with_parameters(violation.parameters())
}
