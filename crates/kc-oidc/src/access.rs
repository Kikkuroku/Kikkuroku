use std::collections::BTreeSet;

use kc_core::expand_roles;
use kc_model::{Client, RealmContext, RoleContainer, RoleId};
use kc_storage::{Page, StorageResult, TenantTransaction};

use crate::scope::GrantedScopes;

/// The roles a token may carry: the user's effective roles, limited to what the client and
/// its scopes allow unless the client has full scope.
pub async fn granted_roles(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    client: &Client,
    scopes: &GrantedScopes,
    effective: BTreeSet<RoleId>,
) -> StorageResult<BTreeSet<RoleId>> {
    if client.full_scope_allowed {
        return Ok(effective);
    }
    let own = tx
        .roles()
        .list(realm, RoleContainer::Client(client.id), None, Page::ALL)
        .await?
        .into_iter()
        .map(|role| role.id);
    let mapped = client.scope_mappings.iter().copied().chain(
        scopes
            .scopes()
            .iter()
            .flat_map(|scope| scope.scope_mappings.iter().copied()),
    );
    let allowed = expand_roles(tx, realm, own.chain(mapped).collect()).await?;
    Ok(effective.intersection(&allowed).copied().collect())
}
