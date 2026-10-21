//! In-memory storage on persistent data structures, for tests and development. Transactions
//! work on immutable snapshots and publish them atomically on commit.

mod atomic;
mod authentication;
mod brokering;
mod client;
mod component;
mod consent;
mod credential;
mod group;
mod organization;
mod realm;
mod role;
mod state;
mod store;
mod system;
mod transaction;
mod user;

pub use store::MemoryStore;
