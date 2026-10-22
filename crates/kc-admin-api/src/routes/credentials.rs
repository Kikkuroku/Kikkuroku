use axum::Json;
use axum::http::StatusCode;
use kc_core::password_violations;
use kc_crypto::PasswordHashing;
use kc_model::vocabulary::required_action::UPDATE_PASSWORD;
use kc_model::{
    AdminResource, Alias, Credential, CredentialData, CredentialId, CredentialKind, Realm, Secret,
    SecretHash, User,
};

use super::users::{self, UserPath};
use crate::error::{AdminError, FieldError, FieldErrors};
use crate::extract::{Body, Ids};
use crate::representation::{
    CredentialRepresentation, PasswordCheck, PasswordReset, PasswordVerdict,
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
    let user = users::find(&request, path.user).await?;
    if user.is_service_account() {
        return Err(AdminError::conflict(SERVICE_ACCOUNT));
    }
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
                .map(|violation| {
                    FieldError::new(field::PASSWORD, violation.message_key())
                        .with_parameters(violation.parameters())
                }),
        )
        .collect()
}

/// The user's credentials without their secrets, by kind and then creation time.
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
    let user = users::find(&request, path.user).await?;
    if user.is_service_account() {
        return Err(AdminError::conflict(SERVICE_ACCOUNT));
    }
    let violations = policy_errors(&request.realm, &user, body.password.expose());
    if !violations.is_empty() {
        return Err(AdminError::validation(violations));
    }
    let hash = hash(request.state.hashing(), body.password).await?;
    let ctx = request.context();
    let current = request
        .tx
        .credentials()
        .list_for_user(ctx, user.id)
        .await?
        .into_iter()
        .find(|credential| credential.kind() == CredentialKind::Password);
    match current {
        Some(credential) => {
            request
                .tx
                .credentials()
                .update(Credential {
                    data: CredentialData::Password(hash),
                    ..credential
                })
                .await?
        }
        None => {
            request
                .tx
                .credentials()
                .create(Credential::new(
                    CredentialId::generate(),
                    ctx,
                    user.id,
                    CredentialData::Password(hash),
                    request.now,
                ))
                .await?
        }
    };
    let id = user.id.to_string();
    let update_password = update_password();
    let required_actions = user
        .required_actions
        .iter()
        .filter(|action| **action != update_password)
        .cloned()
        .chain(body.temporary.then(|| update_password.clone()))
        .collect();
    request
        .tx
        .users()
        .update(User {
            required_actions,
            ..user
        })
        .await?;
    let change = Change::action(
        AdminResource::User,
        &[segment::USERS, &id, segment::PASSWORD],
    );
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn update_password() -> Alias {
    Alias::parse(UPDATE_PASSWORD).expect("built-in required action aliases are valid")
}

/// Argon2 off the async workers.
async fn hash(hashing: PasswordHashing, password: Secret) -> Result<SecretHash, AdminError> {
    tokio::task::spawn_blocking(move || hashing.hash(password.expose()))
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "password hashing failed");
            AdminError::internal()
        })?
        .map_err(AdminError::from)
}
