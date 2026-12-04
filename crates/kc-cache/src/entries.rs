use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use moka::Expiry;
use moka::notification::RemovalCause;
use moka::sync::Cache;
use serde::Serialize;

use crate::epochs::EpochScope;
use crate::key::{CacheKey, Slot};
use crate::shared::CacheConfig;
use crate::weight::{bytes_of, shares};

/// The value of a lookup as read at `epochs`.
#[derive(Clone)]
struct Stored {
    epochs: Vec<u64>,
    value: Arc<dyn Any + Send + Sync>,
    /// How many entries this one counts as.
    shares: u32,
}

/// Entries the cache removed on its own, by cause.
#[derive(Debug, Default)]
struct Removals {
    evicted: AtomicU64,
    expired: AtomicU64,
}

impl Removals {
    fn count(&self, cause: RemovalCause) {
        let counter = match cause {
            RemovalCause::Size => Some(&self.evicted),
            RemovalCause::Expired => Some(&self.expired),
            RemovalCause::Explicit | RemovalCause::Replaced => None,
        };
        if let Some(counter) = counter {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
}

struct Lifetimes {
    configuration: Option<Duration>,
    users: Option<Duration>,
}

impl Lifetimes {
    fn of(&self, slot: &Slot) -> Option<Duration> {
        match slot.scope() {
            EpochScope::Users(..) | EpochScope::Revocations(..) => self.users,
            _ => self.configuration,
        }
    }
}

impl Expiry<Slot, Stored> for Lifetimes {
    fn expire_after_create(&self, slot: &Slot, _: &Stored, _: Instant) -> Option<Duration> {
        self.of(slot)
    }

    fn expire_after_update(
        &self,
        slot: &Slot,
        _: &Stored,
        _: Instant,
        _: Option<Duration>,
    ) -> Option<Duration> {
        self.of(slot)
    }
}

/// The cached values: one per lookup and scope, the one read at the latest epochs. A value
/// read after a write replaces the outdated one, so writes do not multiply what is held.
/// Bounded by [`CacheConfig::max_entries`], where an entry counts as as many entries as it
/// takes shares of [`CacheConfig::max_bytes`].
pub(crate) struct Entries {
    cache: Cache<Slot, Stored>,
    removals: Arc<Removals>,
    /// The bytes one entry may hold before it counts as more than one.
    unit: u64,
}

impl Entries {
    pub(crate) fn new(config: CacheConfig) -> Self {
        let removals = Arc::new(Removals::default());
        let counted = Arc::clone(&removals);
        let cache = Cache::builder()
            .max_capacity(config.max_entries)
            .weigher(|_, stored: &Stored| stored.shares)
            .eviction_listener(move |_, _, cause| counted.count(cause))
            .expire_after(Lifetimes {
                configuration: config.time_to_live,
                users: config.user_time_to_live,
            })
            .build();
        Self {
            cache,
            removals,
            unit: config
                .max_bytes
                .checked_div(config.max_entries)
                .unwrap_or_default(),
        }
    }

    pub(crate) fn get<T: Clone + 'static>(&self, key: &CacheKey) -> Option<T> {
        self.cache
            .get(key.slot())
            .filter(|stored| stored.epochs == key.epochs())
            .and_then(|stored| stored.value.downcast_ref::<T>().cloned())
    }

    /// Keeps `value` unless the lookup holds one read at later epochs.
    pub(crate) fn insert<T: Serialize + Send + Sync + 'static>(&self, key: CacheKey, value: T) {
        let (slot, epochs) = key.into_parts();
        let newer = self
            .cache
            .get(&slot)
            .is_some_and(|stored| stored.epochs > epochs);
        if !newer {
            let shares = shares(bytes_of(&value), self.unit);
            self.cache.insert(
                slot,
                Stored {
                    epochs,
                    value: Arc::new(value),
                    shares,
                },
            );
        }
    }

    pub(crate) fn clear(&self) {
        self.cache.invalidate_all();
    }

    /// Entries held, approximately.
    pub(crate) fn count(&self) -> u64 {
        self.cache.entry_count()
    }

    pub(crate) fn evicted(&self) -> u64 {
        self.removals.evicted.load(Ordering::Relaxed)
    }

    pub(crate) fn expired(&self) -> u64 {
        self.removals.expired.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn settle(&self) {
        self.cache.run_pending_tasks();
    }
}

#[cfg(test)]
mod tests {
    use kc_model::TenantId;

    use super::*;
    use crate::epochs::Epochs;
    use crate::key::Lookup;

    const ENTRIES: u64 = 8;
    const SHARE: usize = 1024;
    const INSERTED: usize = 40;

    fn entries() -> Entries {
        Entries::new(CacheConfig {
            max_entries: ENTRIES,
            max_bytes: ENTRIES * SHARE as u64,
            time_to_live: None,
            user_time_to_live: None,
        })
    }

    fn key(epochs: &Epochs, tenant: TenantId) -> CacheKey {
        CacheKey::at(epochs, epochs, EpochScope::Tenants, Lookup::Tenant(tenant)).unwrap()
    }

    #[test]
    fn large_values_take_the_places_of_as_many_entries_as_they_weigh() {
        let (small, large) = (entries(), entries());
        let epochs = Epochs::default();
        (0..INSERTED).for_each(|_| {
            small.insert(key(&epochs, TenantId::generate()), ());
            large.insert(key(&epochs, TenantId::generate()), "a".repeat(SHARE * 2));
        });
        small.settle();
        large.settle();

        assert_eq!(small.count(), ENTRIES);
        assert!(
            (1..=ENTRIES / 3).contains(&large.count()),
            "values of three shares each: {}",
            large.count()
        );
    }

    #[test]
    fn a_value_larger_than_the_whole_budget_is_not_kept() {
        let entries = entries();
        let key = key(&Epochs::default(), TenantId::generate());
        entries.insert(key.clone(), "a".repeat(SHARE * 9));
        entries.settle();

        assert_eq!(entries.get::<String>(&key), None);
        assert_eq!(entries.count(), 0);
    }

    #[test]
    fn a_lookup_holds_the_value_read_at_the_latest_epochs() {
        let entries = entries();
        let tenant = TenantId::generate();
        let before = Epochs::default();
        let after = before.bumped([EpochScope::Tenants]);
        entries.insert(key(&before, tenant), 1_u32);
        entries.insert(key(&after, tenant), 2_u32);
        assert_eq!(entries.get::<u32>(&key(&before, tenant)), None);
        assert_eq!(entries.get::<u32>(&key(&after, tenant)), Some(2));

        entries.insert(key(&before, tenant), 3_u32);
        entries.settle();
        assert_eq!(entries.get::<u32>(&key(&after, tenant)), Some(2), "kept");
        assert_eq!(entries.count(), 1);
    }
}
