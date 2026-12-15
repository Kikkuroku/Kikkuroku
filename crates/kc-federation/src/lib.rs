//! User federation: the `UserFederation` port each kind of provider implements, and
//! `Federations`, which looks users up at a realm's providers and keeps their imported copies
//! (decision 14).

#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod error;
mod federations;
mod provider;
mod sync;
#[cfg(feature = "testkit")]
pub mod testkit;
mod vocabulary;

pub use error::{FederationError, FederationErrorKind, FederationResult};
pub use federations::{Adoption, DirectoryStatus, Federations, Locked, PasswordHandling};
pub use provider::{
    FederatedUser, FederationProvider, GrantChange, GrantRef, GroupRef, Lookup, PasswordCheck,
    ProviderSettings, RoleRef, UserFederation,
};
pub use sync::{SyncMode, SyncOutcome, remove_imported, unlink_imported};
