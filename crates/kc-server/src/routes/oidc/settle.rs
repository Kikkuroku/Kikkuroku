use std::sync::{Mutex, PoisonError};

use kc_model::{TenantContext, Timestamp};
use kc_oidc::OAuthResult;
use kc_oidc::single_use::UsedUp;
use kc_storage::{Store, TenantTransaction};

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

/// What the requests of one HTTP request used up so far: its client assertion and DPoP proof.
#[derive(Debug, Default)]
pub(crate) struct Used(Mutex<UsedUp>);

impl Used {
    pub(crate) fn note(&self, used: UsedUp) {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *kept = std::mem::take(&mut *kept).and(used);
    }

    fn all(&self) -> UsedUp {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Where and when what a request used up is written again.
#[derive(Clone, Copy)]
pub(crate) struct Remembering<'a> {
    pub(crate) store: &'a dyn Store,
    pub(crate) tenant: TenantContext,
    pub(crate) now: Timestamp,
}

/// [`settle`] for a request that proved who sent it: after a rollback, `used` is written again
/// in a transaction of its own, begun once the request's is gone, so the assertion and the
/// proof of a failed request cannot be presented again. When that write fails the request
/// answers `503` with `Retry-After` instead of its error: the client retries with a fresh
/// assertion and proof, and nothing was answered that tells the old ones failed for another
/// reason.
pub(crate) async fn settle_used<T>(
    tx: Box<dyn TenantTransaction>,
    result: OAuthResult<T>,
    used: &Used,
    remembering: Remembering<'_>,
) -> Result<T, ApiError> {
    let rolled_back = result.as_ref().is_err_and(|err| !err.keeps_writes());
    let settled = settle(tx, result).await;
    let used = used.all();
    if !rolled_back || used.is_empty() {
        return settled;
    }
    match remember(&used, remembering).await {
        Ok(()) => settled,
        Err(error) => {
            tracing::warn!(%error, "what a failed request used up could not be kept");
            Err(ApiError::storage_unavailable())
        }
    }
}

async fn remember(used: &UsedUp, remembering: Remembering<'_>) -> kc_storage::StorageResult<()> {
    let tx = remembering.store.begin(remembering.tenant).await?;
    used.remember(tx.as_ref(), remembering.now).await?;
    tx.commit().await
}

#[cfg(test)]
mod tests {
    use kc_model::{Realm, RealmId, SingleUseEntry, Tenant, TenantId, Timestamp};
    use kc_oidc::{OAuthError, Reason};
    use kc_storage::Store;
    use kc_storage_memory::MemoryStore;

    use super::*;

    const KEY: &str = "written";

    /// Whether what a request wrote before failing with `reason` stays.
    async fn kept(reason: Reason) -> bool {
        let store = MemoryStore::new();
        let now = Timestamp::now();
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
        let entry =
            SingleUseEntry::new(realm, KEY.to_owned(), now + kc_model::TimeDelta::minutes(1));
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

    const ASSERTION: &str = "assertion";
    const OUTAGE: &str = "storage is down";

    /// A store that cannot be reached.
    #[derive(Debug)]
    struct Down;

    #[async_trait::async_trait]
    impl Store for Down {
        async fn begin(
            &self,
            _: TenantContext,
        ) -> kc_storage::StorageResult<Box<dyn TenantTransaction>> {
            Err(kc_storage::StorageError::backend(std::io::Error::other(
                OUTAGE,
            )))
        }

        async fn begin_system(
            &self,
        ) -> kc_storage::StorageResult<Box<dyn kc_storage::SystemTransaction>> {
            Err(kc_storage::StorageError::backend(std::io::Error::other(
                OUTAGE,
            )))
        }
    }

    /// A store with a realm, and a request of it that used an assertion up and then failed
    /// with an invalid code, settled so that what it used up is kept in `keeping`.
    async fn failed_after_authenticating(
        keeping: Option<&dyn Store>,
    ) -> (Result<(), ApiError>, bool) {
        let store = MemoryStore::new();
        let now = Timestamp::now();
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
        let entry = SingleUseEntry::new(
            realm,
            ASSERTION.to_owned(),
            now + kc_model::TimeDelta::minutes(1),
        );
        assert!(
            tx.single_use()
                .put_if_absent(entry.clone(), now)
                .await
                .unwrap()
        );
        let used = Used::default();
        used.note(UsedUp::of(entry));
        let remembering = Remembering {
            store: keeping.unwrap_or(&store),
            tenant,
            now,
        };
        let failed: OAuthResult<()> = Err(OAuthError::from(Reason::InvalidCode));
        let settled = settle_used(tx, failed, &used, remembering).await;
        let tx = store.begin(tenant).await.unwrap();
        let kept = tx
            .single_use()
            .take(realm, ASSERTION, now)
            .await
            .unwrap()
            .is_some();
        (settled, kept)
    }

    #[tokio::test]
    async fn what_a_failed_request_used_up_stays_used_up() {
        let (settled, kept) = failed_after_authenticating(None).await;
        let response = axum::response::IntoResponse::into_response(settled.unwrap_err());
        assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
        assert!(kept);
    }

    #[tokio::test]
    async fn a_request_whose_used_up_entries_cannot_be_kept_answers_unavailable() {
        let (settled, kept) = failed_after_authenticating(Some(&Down)).await;
        let response = axum::response::IntoResponse::into_response(settled.unwrap_err());
        assert_eq!(
            response.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(
            response
                .headers()
                .contains_key(axum::http::header::RETRY_AFTER)
        );
        assert!(!kept);
    }
}
