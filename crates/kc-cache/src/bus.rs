use std::error::Error;
use std::fmt;

use async_trait::async_trait;
use futures::stream::BoxStream;
use kc_model::{RealmId, TenantId};

/// Cache entries that a committed change made outdated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Invalidation {
    /// Every entry; sent when invalidations may have been missed.
    All,
    /// Tenants looked up by id or name.
    Tenants,
    /// Lookups across the realms of a tenant: the realm list and realms by name.
    Tenant(TenantId),
    /// The configuration of one realm.
    Realm(TenantId, RealmId),
    Users(TenantId, RealmId),
    Revocations(TenantId, RealmId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusNotice {
    Invalidated(Invalidation),
    /// Invalidations may be missed until the next [`Invalidation::All`].
    Lost,
}

/// Carries invalidations between the instances that share one storage.
#[async_trait]
pub trait InvalidationBus: Send + Sync + fmt::Debug + 'static {
    /// Announces the invalidations of a committed transaction to every subscription, those of
    /// the publishing instance included.
    async fn publish(&self, invalidations: &[Invalidation]) -> Result<(), BusError>;

    /// What the bus tells from now on. The stream starts with [`Invalidation::All`] once it
    /// hears the bus and repeats it whenever invalidations may have been lost (reconnects, slow
    /// consumers), so a subscriber never keeps an entry it was not told about; it says
    /// [`BusNotice::Lost`] as soon as it stops hearing the bus. It does not fail; it ends only
    /// when the bus shuts down.
    fn subscribe(&self) -> BoxStream<'static, BusNotice>;
}

#[derive(Debug)]
pub struct BusError {
    kind: BusErrorKind,
    source: Box<dyn Error + Send + Sync>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BusErrorKind {
    /// The transport could not be reached.
    Unavailable,
    /// The transport refused the message.
    Rejected,
}

impl BusError {
    pub fn unavailable(source: impl Error + Send + Sync + 'static) -> Self {
        Self {
            kind: BusErrorKind::Unavailable,
            source: Box::new(source),
        }
    }

    pub fn rejected(source: impl Error + Send + Sync + 'static) -> Self {
        Self {
            kind: BusErrorKind::Rejected,
            source: Box::new(source),
        }
    }

    pub fn kind(&self) -> BusErrorKind {
        self.kind
    }
}

impl fmt::Display for BusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            BusErrorKind::Unavailable => write!(f, "invalidation bus unavailable: {}", self.source),
            BusErrorKind::Rejected => write!(f, "invalidation rejected: {}", self.source),
        }
    }
}

impl Error for BusError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}
