use kc_crypto::verify_secret;
use kc_model::{ClientInitialAccess, InitialAccessToken, RealmContext, Timestamp};
use kc_storage::{StorageResult, TenantTransaction};

/// Uses up one registration of the initial access `token` names in `realm`: the access with
/// one use less, or `None` when the token is unknown, its secret wrong, or the access expired
/// or used up. The secret is compared in constant time.
pub async fn redeem(
    tx: &dyn TenantTransaction,
    realm: RealmContext,
    token: &InitialAccessToken,
    now: Timestamp,
) -> StorageResult<Option<ClientInitialAccess>> {
    let Some(access) = tx.client_initial_access().get(realm, token.id).await? else {
        return Ok(None);
    };
    let used = verify_secret(&access.secret, token.secret.expose())
        .then(|| access.consumed(now))
        .flatten();
    match used {
        Some(used) => tx.client_initial_access().update(used).await.map(Some),
        None => Ok(None),
    }
}
