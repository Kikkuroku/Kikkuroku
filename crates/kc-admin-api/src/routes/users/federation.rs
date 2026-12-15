use kc_federation::{FederationErrorKind, GrantChange, Locked};
use kc_model::{GrantOwner, User};

use crate::error::AdminError;
use crate::request::AdminRequest;

/// What the admin API says of a failed write to a user's federation provider. The provider's
/// own words name its servers, bind and entries, which are for those who may read its settings.
pub(in crate::routes) mod detail {
    pub(in crate::routes) const REFUSED: &str = "the user's directory refused the change";
    pub(in crate::routes) const UNAVAILABLE: &str = "the user's directory cannot be reached";
}

/// A federation provider's failure as the admin API answers it: the directory refusing a
/// write is the client's to fix, an unreachable one a bad gateway. The provider's text goes
/// to the log only.
pub(in crate::routes) fn federation_error(err: &kc_federation::FederationError) -> AdminError {
    tracing::warn!(error = %err, "user federation provider failed");
    match err.kind() {
        FederationErrorKind::Refused | FederationErrorKind::Conflict => {
            AdminError::invalid_request(detail::REFUSED)
        }
        FederationErrorKind::Storage => AdminError::internal(),
        _ => AdminError::bad_gateway(detail::UNAVAILABLE),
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
