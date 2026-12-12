use async_trait::async_trait;
use kc_federation::{FederationErrorKind, FederationResult};
use kc_model::{Realm, Timestamp, User, UserOrigin};
use kc_oidc::grant::AccountStatus;

use super::AppState;

/// Imported users answer to their user federation provider: [`kc_federation::Federations::recheck`]
/// in a transaction of its own, so that what it revokes stays revoked when the grant is refused.
/// A re-check that conflicts with another request's re-check of the same user leaves the
/// decision to that one; any other failure refuses.
#[async_trait]
impl AccountStatus for AppState {
    async fn current(&self, realm: &Realm, user: &User, now: Timestamp) -> bool {
        if !matches!(user.origin, UserOrigin::Federated(_)) {
            return true;
        }
        match rechecked(self, realm, user, now).await {
            Ok(may) => may,
            Err(err) if err.kind() == FederationErrorKind::Conflict => true,
            Err(err) => {
                tracing::warn!(user = %user.id, error = %err, "the status re-check of a federated user failed");
                false
            }
        }
    }
}

async fn rechecked(
    state: &AppState,
    realm: &Realm,
    user: &User,
    now: Timestamp,
) -> FederationResult<bool> {
    let tx = state.store().begin(realm.context().tenant()).await?;
    let may = state
        .oidc()
        .login
        .federations()
        .recheck(tx.as_ref(), realm, user, now)
        .await?;
    tx.commit().await?;
    Ok(may)
}
