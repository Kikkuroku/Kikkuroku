//! In-memory storage on persistent data structures, for tests and development. Transactions
//! work on immutable snapshots and publish them atomically on commit.

#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod atomic;
mod authentication;
mod authentication_session;
mod authz;
mod brokering;
mod client;
mod component;
mod consent;
mod credential;
mod ephemeral;
mod event;
mod extension;
mod group;
mod invitation;
mod jobs;
mod key;
mod localization;
mod login_failure;
mod organization;
mod outbox;
mod realm;
mod registration;
mod resource_server;
mod revocation;
mod role;
mod session;
mod state;
mod store;
mod system;
mod theme_image;
mod transaction;
mod user;

pub use store::MemoryStore;
