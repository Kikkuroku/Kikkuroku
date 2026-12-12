//! How many e-mails of a kind one address gets from a realm in a period, counted in the
//! single-use store all instances share: each mail takes one of `max` slots, which frees
//! itself when the period has passed since it was taken.

use std::time::Duration;

use chrono::TimeDelta;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::duration::hours;
use kc_model::{Email, OrganizationId, RealmContext, SaturatingTime, SingleUseEntry, Timestamp};
use kc_storage::{StorageResult, TenantTransaction};

/// The kinds of e-mail counted, each on its own.
pub mod mail {
    /// Organization invitations, first sent or sent again.
    pub const INVITATION: &str = "invitation";
    /// Notices of events on a user's account.
    pub const EVENT_NOTICE: &str = "event-notice";
    /// New addresses an organization invites; counted per organization, not per address.
    pub const INVITED_ADDRESS: &str = "invited-address";
}

/// Namespace of the slots: `<namespace>:<kind>:<address or organization>:<slot>`.
const NAMESPACE: &str = "mail-recipient";
const SEPARATOR: &str = ":";
const DEFAULT_MAX: u32 = 5;
const DEFAULT_PER: Duration = hours(1);
const DEFAULT_PENDING_INVITATIONS: u32 = 200;
const DEFAULT_INVITED_ADDRESSES: u32 = 50;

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
        let counted = Counted {
            realm,
            kind,
            subject: recipient.as_str(),
        };
        take_slot(tx, counted, self.max, self.per, now).await
    }
}

/// How many invitations an organization may have pending, and to how many new addresses it
/// may send one within `per`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvitationLimits {
    pub pending: u32,
    pub addresses: u32,
    pub per: Duration,
}

impl Default for InvitationLimits {
    fn default() -> Self {
        Self {
            pending: DEFAULT_PENDING_INVITATIONS,
            addresses: DEFAULT_INVITED_ADDRESSES,
            per: DEFAULT_PER,
        }
    }
}

impl InvitationLimits {
    /// Counts one more address `organization` invites within the transaction, or says how
    /// long until it may invite the next one.
    pub async fn admit_address(
        self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        organization: OrganizationId,
        now: Timestamp,
    ) -> StorageResult<Result<(), TimeDelta>> {
        let subject = organization.to_string();
        let counted = Counted {
            realm,
            kind: mail::INVITED_ADDRESS,
            subject: &subject,
        };
        take_slot(tx, counted, self.addresses, self.per, now).await
    }
}

/// What a slot is taken for.
#[derive(Debug, Clone, Copy)]
struct Counted<'a> {
    realm: RealmContext,
    kind: &'a str,
    subject: &'a str,
}

impl Counted<'_> {
    fn key(self, slot: u32) -> String {
        [NAMESPACE, self.kind, self.subject, &slot.to_string()].join(SEPARATOR)
    }
}

/// Takes one of `max` slots of `counted`, each free again `per` after it was taken; without a
/// free one, how long until the first frees itself.
async fn take_slot(
    tx: &dyn TenantTransaction,
    counted: Counted<'_>,
    max: u32,
    per: Duration,
    now: Timestamp,
) -> StorageResult<Result<(), TimeDelta>> {
    let frees_at = now.saturating_add(TimeDelta::from_std(per).unwrap_or(TimeDelta::MAX));
    let slots = tx.single_use();
    for slot in 0..max {
        let entry = SingleUseEntry::new(counted.realm, counted.key(slot), frees_at);
        if slots.put_if_absent(entry, now).await? {
            return Ok(Ok(()));
        }
    }
    let taken: Vec<Option<SingleUseEntry>> = stream::iter(0..max)
        .then(|slot| async move {
            tx.single_use()
                .get(counted.realm, &counted.key(slot), now)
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
    async fn an_organization_invites_the_limit_of_addresses_per_period() {
        let (store, tenant, realm) = store().await;
        let tx = store.begin(tenant.context()).await.unwrap();
        let now = Utc::now();
        let limits = InvitationLimits {
            addresses: 1,
            ..InvitationLimits::default()
        };
        let (acme, other) = (OrganizationId::generate(), OrganizationId::generate());
        let admit = async |organization, at| {
            limits
                .admit_address(tx.as_ref(), realm, organization, at)
                .await
                .unwrap()
        };
        assert_eq!(admit(acme, now).await, Ok(()));
        assert_eq!(admit(acme, now).await, Err(TimeDelta::hours(1)));
        assert_eq!(admit(other, now).await, Ok(()));
        assert_eq!(admit(acme, now + TimeDelta::minutes(61)).await, Ok(()));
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
