#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod encryption;
mod error;
mod grouping;
mod guard;
mod observe;
mod query;
mod rekeying;
mod repository;
mod resource_path;
mod store;
pub mod vocabulary;

#[cfg(feature = "testkit")]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "test support fails by panicking"
)]
pub mod testkit;

pub use encryption::{KeyEncryptionKey, KeyEncryptionKeys};
pub use error::{ErrorKind, StorageError, StorageResult};
pub use grouping::grouped_by;
pub use guard::GuardKey;
pub use observe::{Access, PoolStats, StorageObserver, Unobserved, Work};
pub use query::{
    AdminEventQuery, BrokerMatch, BrokerSessions, ClientQuery, ComponentParent, ComponentQuery,
    GroupParent, Holding, LoginEventQuery, OriginFilter, Page, Position, SessionQuery, UserQuery,
};
pub use rekeying::{DataKeyRotation, Rekeyed, Rekeying};
pub use repository::*;
pub use resource_path::ResourcePathPrefix;
pub use store::{Store, SystemTransaction, TenantTransaction};
