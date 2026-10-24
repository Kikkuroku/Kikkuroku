use axum::Json;
use axum::http::StatusCode;
use kc_model::{AdminResource, LoginFailures};

use super::realm_route;
use super::users::{self, UserPath, user_route};
use crate::api::{Api, Doc, delete, get};
use crate::error::AdminError;
use crate::extract::Ids;
use crate::representation::LoginFailuresRepresentation;
use crate::request::{AdminRequest, Change, ManageUser, ManageUsers, ViewUser};
use crate::vocabulary::{segment, tag};

pub(super) fn routes() -> Api {
    Api::new(tag::USERS)
        .route(
            &user_route(&[segment::LOGIN_FAILURES]),
            get(
                read,
                Doc::new("Read the user's failed logins").ok::<LoginFailuresRepresentation>(),
            )
            .delete(
                clear,
                Doc::new("Forget the user's failed logins, ending a temporary lockout")
                    .no_content(),
            ),
        )
        .route(
            &realm_route(&[segment::LOGIN_FAILURES]),
            delete(
                clear_all,
                Doc::new("Forget the failed logins of every user").no_content(),
            ),
        )
}

/// The user's failed logins; all counters are zero when there are none.
async fn read(
    request: AdminRequest<ViewUser>,
    Ids(path): Ids<UserPath>,
) -> Result<Json<LoginFailuresRepresentation>, AdminError> {
    let user = users::find(&request, path.user).await?;
    let failures = request
        .tx
        .login_failures()
        .get(request.context(), user.id)
        .await?
        .unwrap_or_else(|| LoginFailures::none(request.context(), user.id));
    let representation = LoginFailuresRepresentation::of(&failures, request.now);
    request.close().await?;
    Ok(Json(representation))
}

/// Forgets the user's failed logins, which ends a temporary lockout. A permanent lockout
/// disabled the user, who stays disabled until enabled again.
async fn clear(
    request: AdminRequest<ManageUser>,
    Ids(path): Ids<UserPath>,
) -> Result<StatusCode, AdminError> {
    let user = users::find(&request, path.user).await?;
    let id = user.id.to_string();
    let removed = request
        .tx
        .login_failures()
        .delete(request.context(), user.id)
        .await?;
    let change = removed.then(|| {
        Change::delete(
            AdminResource::UserLoginFailure,
            &[segment::USERS, &id, segment::LOGIN_FAILURES],
        )
    });
    request.commit(change).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Forgets the failed logins of every user of the realm.
async fn clear_all(request: AdminRequest<ManageUsers>) -> Result<StatusCode, AdminError> {
    request
        .tx
        .login_failures()
        .delete_all(request.context())
        .await?;
    let change = Change::delete(AdminResource::UserLoginFailure, &[segment::LOGIN_FAILURES]);
    request.commit([change]).await?;
    Ok(StatusCode::NO_CONTENT)
}
