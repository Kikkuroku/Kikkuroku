//! User federation: the `UserFederation` port each kind of provider implements, and
//! `Federations`, which looks users up at a realm's providers and keeps their imported copies
//! (decision 14).

mod error;
mod federations;
mod provider;
#[cfg(feature = "testkit")]
pub mod testkit;

pub use error::{FederationError, FederationErrorKind, FederationResult};
pub use federations::Federations;
pub use provider::{
    FederatedUser, FederationProvider, GroupRef, Lookup, ProviderSettings, RoleRef, UserFederation,
};
