//! How many e-mails of a kind one address gets from a realm in a period, counted in the
//! single-use store all instances share: each mail takes one of `max` slots, which frees
//! itself when the period has passed since it was taken.

use std::time::Duration;

use chrono::TimeDelta;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::duration::hours;
use kc_model::{Email, RealmContext, SaturatingTime, SingleUseEntry, Timestamp};
use kc_storage::{StorageResult, TenantTransaction};

/// The kinds of e-mail counted, each on its own.
pub mod mail {
    /// Organization invitations, first sent or sent again.
    pub const INVITATION: &str = "invitation";
    /// Notices of events on a user's account.
    pub const EVENT_NOTICE: &str = "event-notice";
}

/// Namespace of the slots: `<namespace>:<kind>:<address>:<slot>`.
const NAMESPACE: &str = "mail-recipient";
const SEPARATOR: &str = ":";
const DEFAULT_MAX: u32 = 5;
const DEFAULT_PER: Duration = hours(1);

/// At most `max` e-mails of a kind to one address of a realm within `per`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecipientLimit {
    pub max: u32,
    pub per: Duration,
}

impl Default for RecipientLimit {
    fn default() -> Self {
        Self {
            max: DEFAULT_MAX,
            per: DEFAULT_PER,
        }
    }
}

impl RecipientLimit {
    /// Counts one more e-mail of `kind` to `recipient` within the transaction, or says how
    /// long until the address may get the next one.
    pub async fn admit(
        self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        kind: &str,
        recipient: &Email,
        now: Timestamp,
    ) -> StorageResult<Result<(), TimeDelta>> {
        let frees_at = now.saturating_add(TimeDelta::from_std(self.per).unwrap_or(TimeDelta::MAX));
        let slots = tx.single_use();
        for slot in 0..self.max {
            let entry = SingleUseEntry::new(realm, key(kind, recipient, slot), frees_at);
            if slots.put_if_absent(entry, now).await? {
                return Ok(Ok(()));
            }
        }
        let taken: Vec<Option<SingleUseEntry>> = stream::iter(0..self.max)
            .then(|slot| async move {
                tx.single_use()
                    .get(realm, &key(kind, recipient, slot), now)
                    .await
            })
            .try_collect()
            .await?;
        let next = taken
            .into_iter()
            .flatten()
            .map(|slot| slot.expires_at)
            .min()
            .unwrap_or(frees_at);
        Ok(Err(next.signed_duration_since(now)))
    }
}

fn key(kind: &str, recipient: &Email, slot: u32) -> String {
    [NAMESPACE, kind, recipient.as_str(), &slot.to_string()].join(SEPARATOR)
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_model::{RealmId, Tenant, TenantId};
    use kc_storage::Store;
    use kc_storage_memory::MemoryStore;

    use super::*;
    use crate::{default_keys, provision_tenant};

    const JANE: &str = "jane@corp.example";
    const JOE: &str = "joe@corp.example";
    const LIMIT: RecipientLimit = RecipientLimit {
        max: 2,
        per: hours(1),
    };

    async fn store() -> (MemoryStore, Tenant, RealmContext) {
        let store = MemoryStore::new();
        let now = Utc::now();
        let tenant = Tenant::new(TenantId::generate(), "acme".parse().unwrap(), now);
        let realm_id = RealmId::generate();
        let keys = default_keys(tenant.context().realm(realm_id), now)
            .await
            .unwrap();
        let (tenant, realm) =
            provision_tenant(&store, tenant, realm_id, "main".parse().unwrap(), keys)
                .await
                .unwrap();
        let context = realm.context();
        (store, tenant, context)
    }

    #[tokio::test]
    async fn an_address_gets_the_limit_per_period_and_kinds_and_addresses_count_apart() {
        let (store, tenant, realm) = store().await;
        let tx = store.begin(tenant.context()).await.unwrap();
        let now = Utc::now();
        let jane: Email = JANE.parse().unwrap();
        let joe: Email = JOE.parse().unwrap();
        let admit = async |kind: &str, to: &Email, at: Timestamp| {
            LIMIT.admit(tx.as_ref(), realm, kind, to, at).await.unwrap()
        };

        assert_eq!(admit(mail::INVITATION, &jane, now).await, Ok(()));
        let later = now + TimeDelta::minutes(20);
        assert_eq!(admit(mail::INVITATION, &jane, later).await, Ok(()));
        let refused = now + TimeDelta::minutes(30);
        assert_eq!(
            admit(mail::INVITATION, &jane, refused).await,
            Err(TimeDelta::minutes(30)),
            "until the first slot frees itself"
        );
        assert_eq!(admit(mail::EVENT_NOTICE, &jane, refused).await, Ok(()));
        assert_eq!(admit(mail::INVITATION, &joe, refused).await, Ok(()));

        let freed = now + TimeDelta::minutes(61);
        assert_eq!(admit(mail::INVITATION, &jane, freed).await, Ok(()));
        assert_eq!(
            admit(mail::INVITATION, &jane, freed).await,
            Err(TimeDelta::minutes(19))
        );
    }
}
