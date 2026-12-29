use async_trait::async_trait;
use kc_federation::{FederationErrorKind, FederationResult};
use kc_model::{Impersonation, Realm, Timestamp, User, UserOrigin, UserSessionId};
use kc_oidc::grant::AccountStatus;
use kc_oidc::impersonation::acts;
use kc_storage::StorageResult;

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

    async fn acts(
        &self,
        impersonation: &Impersonation,
        acting: UserSessionId,
        now: Timestamp,
    ) -> bool {
        still_acts(self, impersonation, acting, now)
            .await
            .unwrap_or_else(|err| {
                tracing::warn!(error = %err, "checking whether an impersonator still acts failed");
                false
            })
    }
}

async fn still_acts(
    state: &AppState,
    impersonation: &Impersonation,
    acting: UserSessionId,
    now: Timestamp,
) -> StorageResult<bool> {
    let Some(home) = &impersonation.home else {
        return Ok(false);
    };
    let tx = state.store().begin(home.context.tenant()).await?;
    let acts = acts(tx.as_ref(), home.context, impersonation, acting, now).await?;
    tx.rollback().await?;
    Ok(acts)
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
