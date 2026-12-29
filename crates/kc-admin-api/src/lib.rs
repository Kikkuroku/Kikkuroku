//! The admin REST API: own JSON representations below `/admin/v1/realms/{realm}`, bearer
//! token authentication against the issuing realm, pluggable authorization and admin events
//! recorded in the mutating transaction.

#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod admin_scope;
mod api;
pub mod auth;
mod carried;
pub mod components;
mod cors;
mod delegation;
mod error;
mod escalation;
mod extract;
pub mod invitation;
mod negotiation;
mod openapi;
mod operations;
mod paging;
mod preconditions;
mod quota;
pub mod representation;
mod request;
mod role_claims;
mod routes;
mod scanning;
mod state;
mod supervision;
pub mod transfer;
mod unheld;
mod usage;
pub mod user_mail;
mod version;
pub mod violation;
mod visibility;
pub mod vocabulary;

pub use crate::auth::{
    AdminAction, AdminActor, AdminArea, AdminAuthorizer, AdminRole, AdminTarget,
    AuthorizationContext, Denied, PermissionAuthorizer, Reach, RoleAuthorizer,
};
pub use crate::cors::cross_origin;
pub use crate::error::{AdminError, AdminErrorKind};
pub use crate::paging::{CursorPage, Paged};
pub use crate::routes::{openapi, router};
pub use crate::state::{AdminState, Tenancy};
pub use crate::usage::ComponentUse;
pub use kc_openapi::{swagger_ui, swagger_ui_init, swagger_ui_policy};
