#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::unreachable,
    clippy::arithmetic_side_effects,
    reason = "tests fail by panicking"
)]

mod client_encryption;
mod client_policy;
mod dpop;
mod exchange_scopes;
mod grant_scopes;
mod grants;
mod impersonation;
mod introspection;
mod jwt_bearer;
mod logout;
mod mapper_roles;
mod mtls;
mod organizations;
mod preview;
mod refresh_rotation;
mod registration;
mod request_object;
mod resources;
mod uma_ticket;
