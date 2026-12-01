use kc_core::built_in_client_role;
use kc_model::Realm;
use kc_model::vocabulary::management;
use kc_storage::{Page, StorageResult, Store};

/// One holder answers whether the realm has an administrator.
const ONE: Page = Page::first(1);

/// Whether anybody administers the installation yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Installation {
    /// Nobody holds `realm-admin` of the `master` realm: the bootstrap credentials apply.
    Unadministered,
    /// A user or a service account holds `realm-admin`: the bootstrap credentials create nothing.
    Administered,
}

impl Installation {
    /// Says that `setting` is still configured although it creates nothing any more. The
    /// setting's value is never logged.
    pub(super) fn warn_of_leftover(self, setting: &'static str) {
        if self == Self::Administered {
            tracing::warn!(
                setting,
                "a bootstrap credential is still configured although the installation has an \
                 administrator; it creates nothing any more, remove it"
            );
        }
    }
}

/// Looks for a direct holder of `realm-admin`, enabled or not, a person or a service account.
pub(super) async fn installation(store: &dyn Store, realm: &Realm) -> StorageResult<Installation> {
    let realm_admin = built_in_client_role(
        realm.id,
        management::CLIENT_ID,
        management::role::REALM_ADMIN,
    );
    let tx = store.begin(realm.context().tenant()).await?;
    let holders = tx
        .users()
        .users_with_role(realm.context(), realm_admin, ONE)
        .await?;
    tx.rollback().await?;
    Ok(if holders.is_empty() {
        Installation::Unadministered
    } else {
        Installation::Administered
    })
}
