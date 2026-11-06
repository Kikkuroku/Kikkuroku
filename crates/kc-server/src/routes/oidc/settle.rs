use kc_oidc::OAuthResult;
use kc_storage::TenantTransaction;

use crate::error::ApiError;

/// Commits on success and with errors that keep their writes (a revocation, a poll), rolls
/// back otherwise.
pub(crate) async fn settle<T>(
    tx: Box<dyn TenantTransaction>,
    result: OAuthResult<T>,
) -> Result<T, ApiError> {
    match result {
        Ok(value) => {
            tx.commit().await?;
            Ok(value)
        }
        Err(err) if err.keeps_writes() => {
            tx.commit().await?;
            Err(err.into())
        }
        Err(err) => {
            tx.rollback().await?;
            Err(err.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_model::{Realm, RealmId, SingleUseEntry, Tenant, TenantId};
    use kc_oidc::{OAuthError, Reason};
    use kc_storage::Store;
    use kc_storage_memory::MemoryStore;

    use super::*;

    const KEY: &str = "written";

    /// Whether what a request wrote before failing with `reason` stays.
    async fn kept(reason: Reason) -> bool {
        let store = MemoryStore::new();
        let now = Utc::now();
        let sys = store.begin_system().await.unwrap();
        let tenant = sys
            .tenants()
            .create(Tenant::new(
                TenantId::generate(),
                "acme".parse().unwrap(),
                now,
            ))
            .await
            .unwrap()
            .context();
        sys.commit().await.unwrap();
        let setup = store.begin(tenant).await.unwrap();
        let realm = setup
            .realms()
            .create(Realm::new(
                RealmId::generate(),
                tenant,
                "main".parse().unwrap(),
            ))
            .await
            .unwrap()
            .context();
        setup.commit().await.unwrap();
        let tx = store.begin(tenant).await.unwrap();
        let entry = SingleUseEntry::new(realm, KEY.to_owned(), now + chrono::TimeDelta::minutes(1));
        tx.single_use().put_if_absent(entry, now).await.unwrap();
        let failed: OAuthResult<()> = Err(OAuthError::from(reason));
        assert!(settle(tx, failed).await.is_err());
        let tx = store.begin(tenant).await.unwrap();
        tx.single_use()
            .take(realm, KEY, now)
            .await
            .unwrap()
            .is_some()
    }

    #[tokio::test]
    async fn revocations_answered_with_an_error_stay() {
        assert!(kept(Reason::StaleRefreshToken).await);
        assert!(!kept(Reason::InvalidCode).await);
    }
}
