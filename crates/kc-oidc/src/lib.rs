#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod access;
mod action_link;
pub mod authorize;
pub mod binding;
mod claims;
pub mod client_auth;
mod client_encryption;
pub mod client_policy;
pub mod delegation;
pub mod dpop;
pub mod endpoint;
mod error;
pub mod grant;
pub mod impersonation;
mod issue;
pub mod logout;
pub mod organization;
mod params;
pub mod preview;
pub mod registration;
pub mod resource_set;
mod restriction;
mod scope;
pub mod single_use;
pub mod step_up;
mod token;
pub mod vocabulary;

pub use access::{granted_roles, mapped_roles};
pub use action_link::{link_url, signed_for_realm};
pub use claims::{
    ClaimMapper, Claims, CustomMapper, GrantedRole, MappedToken, MapperError, MapperRegistry,
    RealmMappers, RoleGrant, RoleMapper, RoleOwner, SubjectData, SubjectOrganization,
    SubjectRequest, TokenSubject, allowed_origins, claim_value, coerce, with_claim,
};
pub use client_encryption::{UserInfoResponse, token_response_for, userinfo_response_for};
pub use error::{OAuthError, OAuthErrorKind, OAuthResult, Reason};
pub use issue::{Issuance, Issuer, Signed, TokenResponse};
pub use params::Params;
pub use restriction::AudienceRestriction;
pub use scope::{GrantedScopes, ScopeRequest};
pub use token::{
    AccessToken, Actor, Authorization, GrantedPermission, IdToken, KeySource, LogoutEvents,
    LogoutToken, MayAct, MissingLogoutEvent, RESERVED_CLAIMS, RefreshToken, StoredKeys,
    TokenClaims, TokenUse, sign, verify,
};
