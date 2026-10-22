//! The admin REST API: own JSON representations below `/admin/v1/realms/{realm}`, bearer
//! token authentication against the issuing realm, pluggable authorization and admin events
//! recorded in the mutating transaction.

pub mod auth;
mod error;
mod extract;
mod paging;
pub mod representation;
mod request;
mod routes;
mod state;
pub mod transfer;
pub mod vocabulary;

pub use crate::auth::{
    AdminAction, AdminActor, AdminArea, AdminAuthorizer, AdminRole, AdminTarget, Denied, Reach,
    RoleAuthorizer,
};
pub use crate::error::{AdminError, AdminErrorKind, FieldError, FieldErrors};
pub use crate::paging::Paged;
pub use crate::routes::router;
pub use crate::state::{AdminState, Tenancy};
