//! The account API: users manage their own account below `/realms/{realm}/account/v1` with
//! bearer tokens their realm issued for it (audience `account`), from the browser origins of
//! the token's client.

#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod cors;
pub mod device;
mod error;
mod extract;
mod openapi;
pub mod representation;
mod request;
mod role;
mod routes;
mod state;
mod violation;
pub mod vocabulary;

use axum::Router;
use axum::middleware::from_fn;
use serde_json::Value;

pub use crate::error::{AccountError, AccountErrorKind, FieldErrorRepresentation};
pub use crate::role::AccountRole;
pub use crate::state::{AccountState, Realms};

/// The account API's routes.
pub fn router<S: Clone + Send + Sync + 'static>(state: AccountState) -> Router<S> {
    routes::api()
        .into_parts()
        .0
        .layer(from_fn(cors::cors))
        .with_state(state)
}

/// The OpenAPI 3.1 document of [`router`], without servers: they depend on how the server
/// resolves tenants.
pub fn openapi() -> Result<Value, serde_json::Error> {
    openapi::document(&routes::api().into_parts().1)
}
