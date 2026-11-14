use kc_federation::{FederationErrorKind, GrantChange, Locked};
use kc_model::{GrantOwner, User};

use crate::error::AdminError;
use crate::request::AdminRequest;

/// A federation provider's failure as the admin API answers it: the directory refusing a
/// write is the client's to fix, an unreachable one a bad gateway.
pub(super) fn federation_error(err: &kc_federation::FederationError) -> AdminError {
    match err.kind() {
        FederationErrorKind::Refused => AdminError::invalid_request(err.to_string()),
        FederationErrorKind::Storage => AdminError::internal(),
        _ => AdminError::bad_gateway(err.to_string()),
    }
}

/// Makes `change` of `user`'s roles or groups at their writable provider when one of its
/// mappers translates it back: the owner the realm then keeps the grant under.
pub(in crate::routes) async fn provider_grant<P>(
    request: &AdminRequest<P>,
    user: &User,
    change: GrantChange,
) -> Result<Option<GrantOwner>, AdminError> {
    request
        .state
        .federations()
        .write_grant(request.tx.as_ref(), &request.realm, user, &change)
        .await
        .map_err(|err| federation_error(&err))
}

/// What the realm may not change of `user`, their federation provider owning it.
pub(in crate::routes) async fn locked<P>(
    request: &AdminRequest<P>,
    user: &User,
) -> Result<Locked, AdminError> {
    request
        .state
        .federations()
        .locked(request.tx.as_ref(), &request.realm, user)
        .await
        .map_err(|err| federation_error(&err))
}
