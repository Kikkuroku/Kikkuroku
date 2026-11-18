//! The authorization policy core: what policies decide about an [`Identity`] and how decisions
//! combine under a decision strategy. Pure: callers gather the identity's facts (effective roles,
//! group lineage) before deciding, so the same policies serve admin permissions and resource
//! servers ([`protection`]).

#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod admin;
mod decision;
mod identity;
mod policy;
pub mod protection;

pub use self::admin::{AccessRequest, AdminPermissions, Applicable, Covering, Explanation};
pub use self::decision::{Decision, decide_by};
pub use self::identity::Identity;
pub use self::policy::{CompileError, CompileErrorKind, Policies, Policy};
