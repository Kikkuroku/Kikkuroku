use kc_model::RealmContext;
use kc_model::vocabulary::admin_ui;
use kc_storage::{StorageResult, TenantTransaction};

use crate::blueprint::{AdminUi, is_admin_ui};

/// What [`configure_admin_ui`] did to an admin realm's `admin-ui` client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminUiChange {
    Unchanged,
    /// Created in a realm from before the client existed.
    Created,
    Updated,
    /// Another client has its `client_id`, so the admin realm has no `admin-ui` client.
    Taken,
}

/// Makes the `admin-ui` client of the admin realm `realm` what `ui` describes, creating it in
/// realms from before it existed.
pub async fn configure_admin_ui(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    ui: &AdminUi,
) -> StorageResult<AdminUiChange> {
    let client_id = ui.client(realm).client_id;
    match tx.clients().get_by_client_id(realm, &client_id).await? {
        None => {
            tx.clients().create(ui.client(realm)).await?;
            Ok(AdminUiChange::Created)
        }
        Some(stored) if !is_admin_ui(&stored) => {
            tracing::warn!(
                client_id = admin_ui::CLIENT_ID,
                "a client of an admin realm has the admin UI's client_id, so the admin UI cannot \
                 sign in there"
            );
            Ok(AdminUiChange::Taken)
        }
        Some(stored) => {
            let configured = ui.configure(stored.clone());
            if configured == stored {
                Ok(AdminUiChange::Unchanged)
            } else {
                tx.clients().update(configured).await?;
                Ok(AdminUiChange::Updated)
            }
        }
    }
}
