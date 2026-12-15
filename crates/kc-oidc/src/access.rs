use std::collections::BTreeSet;

use kc_core::expand_roles;
use kc_model::vocabulary::account;
use kc_model::{Client, ClientIdentifier, RealmContext, RoleContainer, RoleId};
use kc_storage::{Page, StorageResult, TenantTransaction};

use crate::scope::GrantedScopes;

/// The roles a token may carry: the user's effective roles, limited to what the client and
/// its scopes allow unless the client has full scope. Full scope does not reach the roles of
/// the `account` client: a token carries those only within the role scope.
pub async fn granted_roles(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    client: &Client,
    scopes: &GrantedScopes,
    effective: BTreeSet<RoleId>,
) -> StorageResult<BTreeSet<RoleId>> {
    if !client.full_scope_allowed {
        return mapped_roles(tx, realm, client, scopes, effective).await;
    }
    let held = held_account_roles(tx, realm, &effective).await?;
    if held.is_empty() {
        return Ok(effective);
    }
    let mapped = mapped_roles(tx, realm, client, scopes, held.clone()).await?;
    Ok(effective
        .into_iter()
        .filter(|role| !held.contains(role) || mapped.contains(role))
        .collect())
}

/// The roles of the realm's `account` client among `effective`.
async fn held_account_roles(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    effective: &BTreeSet<RoleId>,
) -> StorageResult<BTreeSet<RoleId>> {
    let Some(account) = tx
        .clients()
        .get_by_client_id(realm, &ClientIdentifier::from_builtin(account::CLIENT_ID))
        .await?
    else {
        return Ok(BTreeSet::new());
    };
    Ok(tx
        .roles()
        .list(realm, RoleContainer::Client(account.id), None, Page::ALL)
        .await?
        .into_iter()
        .map(|role| role.id)
        .filter(|role| effective.contains(role))
        .collect())
}

/// The roles among `effective` within the role scope of `client` and `scopes`, whether the
/// client has full scope or not: its own roles and the roles mapped to it or to the scopes,
/// with what they contain.
pub async fn mapped_roles(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    client: &Client,
    scopes: &GrantedScopes,
    effective: BTreeSet<RoleId>,
) -> StorageResult<BTreeSet<RoleId>> {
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
