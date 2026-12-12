use std::time::Duration;

use chrono::TimeDelta;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{Realm, SingleUseEntry, Timestamp, UserId};
use kc_storage::{GuardKey, TenantTransaction};

use crate::error::AuthResult;
use crate::vocabulary::single_use;

/// Wrong one-time codes a user may give within [`WRONG_CODE_WINDOW`], whatever the realm's
/// brute-force protection says.
pub const MAX_WRONG_CODES: u8 = 5;

/// How long a wrong one-time code counts against its user.
pub const WRONG_CODE_WINDOW: Duration = Duration::from_secs(15 * 60);

/// The key of the `slot`-th wrong code `user` may give within the window.
fn slot_key(user: UserId, slot: u8) -> String {
    [single_use::WRONG_CODE, &user.to_string(), &slot.to_string()].join(single_use::SEPARATOR)
}

/// The slots of `user` no wrong code holds at `now`.
async fn free_slots(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    user: UserId,
    now: Timestamp,
) -> AuthResult<Vec<u8>> {
    let context = realm.context();
    Ok(stream::iter(0..MAX_WRONG_CODES)
        .then(|slot| async move {
            let held = tx
                .single_use()
                .get(context, &slot_key(user, slot), now)
                .await?;
            Ok::<_, kc_storage::StorageError>(held.is_none().then_some(slot))
        })
        .try_collect::<Vec<Option<u8>>>()
        .await?
        .into_iter()
        .flatten()
        .collect())
}

/// Whether `user` gave as many wrong one-time codes within the window as they may: a step
/// then refuses their codes without checking them. Takes the user's turn first, so codes
/// sent at once are not all checked against the same count; the count lives in the tenant's
/// store, so every instance and every login of the user sees it.
pub(crate) async fn out_of_codes(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    user: UserId,
    now: Timestamp,
) -> AuthResult<bool> {
    tx.guard(GuardKey::LoginAttempts(user)).await?;
    Ok(free_slots(tx, realm, user, now).await?.is_empty())
}

/// Counts a wrong one-time code of `user` for the window.
pub(crate) async fn wrong_code(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    user: UserId,
    now: Timestamp,
) -> AuthResult<()> {
    let expires_at = TimeDelta::from_std(WRONG_CODE_WINDOW)
        .ok()
        .and_then(|window| now.checked_add_signed(window))
        .unwrap_or(now);
    if let Some(slot) = free_slots(tx, realm, user, now).await?.into_iter().next() {
        let entry = SingleUseEntry::new(realm.context(), slot_key(user, slot), expires_at);
        tx.single_use().put_if_absent(entry, now).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_wrong_code_of_a_user_has_its_own_key() {
        let (ada, bob) = (UserId::generate(), UserId::generate());
        let keys: std::collections::BTreeSet<String> = (0..MAX_WRONG_CODES)
            .flat_map(|slot| [slot_key(ada, slot), slot_key(bob, slot)])
            .collect();
        assert_eq!(keys.len(), usize::from(MAX_WRONG_CODES) * 2);
    }
}
