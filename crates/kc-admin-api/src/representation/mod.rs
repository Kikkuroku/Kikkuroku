//! The admin API's own JSON representations and their mapping to and from the model.
//!
//! Inputs reject unknown members. Read-only members (ids, timestamps, derived values) may be
//! sent back unchanged and are ignored; write-only values (secrets, passwords) never appear in
//! responses except where documented.

mod assertion_grants;
mod authentication;
mod authz;
mod caller;
mod client;
mod client_scope;
mod cluster;
mod credential;
mod event;
mod extension;
mod group;
mod identity_provider;
mod identity_provider_mapper;
mod initial_access;
mod invitation;
mod key;
mod limits;
mod localization;
mod organization;
mod organization_theme;
mod password_check;
mod permission_check;
mod protocol_mapper;
mod realm;
mod required_action;
mod resource_server;
mod role;
mod role_origin;
mod saml;
mod saml_mapper;
mod saml_provider;
mod server_info;
mod session;
pub mod settings;
mod tenant;
mod token_preview;
mod usage;
mod user;
mod user_federation;
mod user_mail;
mod user_query;

use std::time::Duration;

use kc_model::Invalid;
use kc_model::realm::SignatureAlgorithm;
use kc_model::validation::Refused;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use self::assertion_grants::AssertionGrantsRepresentation;
pub use self::authentication::{
    FlowBindingsRepresentation, FlowCopy, FlowKindRepresentation, FlowRepresentation,
    ProviderKindRepresentation, ProviderRepresentation, RequirementRepresentation,
    StepRepresentation, renumbered,
};
pub(crate) use self::authz::access_request;
pub use self::authz::{
    AdminEvaluationRepresentation, AdminEvaluationRequest, AdminPermissionRepresentation,
    EvaluatedAccess, EvaluatedPermissionRepresentation, EvaluatedPolicyRepresentation,
    PolicyRepresentation, aggregate_members, compile_refusal,
};
pub use self::caller::{
    AdministeredOrganizationRepresentation, CallerRepresentation, CallerStepUpRepresentation,
    CallerUserRepresentation, IssuerRepresentation, ReachRepresentation,
};
pub use self::client::{
    AccessTokenFormatRepresentation, AccessTokenProfileRepresentation,
    BackchannelLogoutRepresentation, ClientAuthenticationRepresentation, ClientCibaRepresentation,
    ClientEncryptionRepresentation, ClientRepresentation, ClientResponse, ClientSecretResponse,
    EncryptionRepresentation, OidcRepresentation, PostLogoutRedirectsRepresentation,
    RequestObjectsRepresentation, ScopeBindingRepresentation,
};
pub use self::client_scope::{
    ClientScopeRepresentation, ConsentRepresentation, ScopeParameterRepresentation,
};
pub use self::cluster::{
    CheckStatusRepresentation, ClusterRepresentation, InstanceCheckRepresentation,
    InstanceRepresentation,
};
pub use self::credential::{
    CredentialLabel, CredentialRepresentation, LoginFailuresRepresentation,
};
pub use self::event::{
    AdminActorRepresentation, AdminEventRepresentation, LoginEventRepresentation,
};
pub use self::extension::{ExtensionModuleRepresentation, ExtensionRepresentation};
pub use self::group::GroupRepresentation;
pub use self::identity_provider::{
    EndpointsRepresentation, IdentityProviderRepresentation, OidcProviderRepresentation,
    ProviderAuthenticationRepresentation, ProviderConfigRepresentation,
};
pub use self::identity_provider_mapper::{
    FederatedIdentityRepresentation, IdentityProviderMapperRepresentation, IdpMappingRepresentation,
};
pub use self::initial_access::{
    InitialAccessRepresentation, IssuedInitialAccess, NewInitialAccess,
};
pub use self::invitation::{
    InvitationRepresentation, InvitationStatusRepresentation, NewInvitation,
};
pub(crate) use self::key::unusable;
pub use self::key::{
    KeyChange, KeyImport, KeyImportMaterial, KeyRepresentation, KeyRotation, NewKey,
};
pub use self::limits::{
    LimitsRepresentation, QuotaRepresentation, RateLimitRepresentation, RequestRateRepresentation,
    ShareRepresentation, Unlimited,
};
pub use self::localization::{LocalizedTextRepresentation, LocalizedTextsRepresentation};
pub use self::organization::{
    AdminAppointment, DomainRepresentation, IdentityProviderLinkRepresentation, MembershipOptions,
    MembershipTypeRepresentation, OrganizationAdminRepresentation,
    OrganizationMemberRepresentation, OrganizationRepresentation,
};
pub use self::organization_theme::OrganizationThemeRepresentation;
pub use self::password_check::{
    PasswordCheck, PasswordPolicyCheck, PasswordVerdict, UncheckedRuleRepresentation,
};
pub use self::permission_check::{PermissionCheck, PermissionCheckResult};
pub use self::protocol_mapper::{
    ClaimRepresentation, ClaimTypeRepresentation, MappingRepresentation,
    OrganizationDetailRepresentation, OrganizationFormatRepresentation,
    ProtocolMapperRepresentation, TokenTargetRepresentation, UserPropertyRepresentation,
};
pub use self::realm::{RealmRepresentation, TlsRequired};
pub use self::required_action::{
    RequiredActionChange, RequiredActionRegistration, RequiredActionRepresentation,
};
pub use self::resource_server::{
    AccessRepresentation, DecisionRepresentation, EvaluationRepresentation, EvaluationRequest,
    PermissionDecisionRepresentation, ReasonRepresentation, RequestedRepresentation,
    ResourceDecisionRepresentation, ResourcePermissionRepresentation, ResourceRepresentation,
    ResourceScopeRepresentation, ResourceServerRepresentation,
};
pub use self::role::RoleRepresentation;
pub use self::role_origin::{
    GroupReference, HeldRoleRepresentation, RoleOriginRepresentation, RoleSourceRepresentation,
};
pub use self::saml::{
    AssertionEncryptionRepresentation, IdpInitiatedRepresentation, NameIdPolicyRepresentation,
    RequestSigningRepresentation, SamlEndpointsRepresentation, SamlRepresentation,
};
pub use self::saml_mapper::{SamlAttributeRepresentation, SamlValueRepresentation};
pub use self::saml_provider::{
    SamlPrincipalRepresentation, SamlProviderRepresentation, SamlServiceRepresentation,
    SignedRequestsRepresentation,
};
pub use self::server_info::{ExtensionPoint, ProviderCatalog, ServerInfoRepresentation};
pub use self::session::{
    ImpersonationLinkRepresentation, ImpersonationLinkRequest, ImpersonatorRepresentation,
    SessionKindRepresentation, UserConsentRepresentation, UserSessionRepresentation,
};
pub use self::tenant::{
    AliasModeRepresentation, DomainsRepresentation, NewTenant, TenantAdmin, TenantRepresentation,
};
pub use self::token_preview::{
    PreviewedTokenRepresentation, TokenPreviewMapperRepresentation, TokenPreviewRepresentation,
    TokenPreviewScopeRepresentation,
};
pub use self::usage::{QuotaUsageRepresentation, TenantUsageRepresentation};
pub use self::user::{
    AttributeAccessRepresentation, AttributeMetadataRepresentation, Count, PasswordHashImport,
    PasswordReset, ProfileMetadataRepresentation, UserOriginRepresentation, UserRepresentation,
    profile_error,
};
pub use self::user_federation::{
    LdapBindRepresentation, LdapConnectionRepresentation, LdapMapperRepresentation,
    LdapMappingRepresentation, LdapUsersRepresentation, MapperReference,
    MembershipTargetRepresentation, NameRuleRepresentation, UserFederationRepresentation,
};
pub use self::user_mail::{EmailTest, ExecuteActionsEmail, VerificationEmail};
pub use self::user_query::{
    GroupCriterion, GroupMembersRepresentation, OriginCriterion, RoleCriterion,
    RoleHoldingRepresentation, UserCriteria,
};

/// Serde default of members that are `true` unless sent.
pub(crate) const fn yes() -> bool {
    true
}

pub(crate) const fn seconds(duration: Duration) -> u64 {
    duration.as_secs()
}

pub(crate) const fn from_seconds(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// An error for `field` unless `seconds` is positive.
pub(crate) fn positive(field: &str, seconds: u64) -> Option<Refused> {
    (seconds == 0).then(|| Refused::new(field, Invalid::NotPositive))
}

/// JWS algorithms (RFC 7518) tokens may be signed with.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
pub enum SigningAlgorithm {
    #[serde(rename = "RS256")]
    Rs256,
    #[serde(rename = "RS384")]
    Rs384,
    #[serde(rename = "RS512")]
    Rs512,
    #[serde(rename = "PS256")]
    Ps256,
    #[serde(rename = "PS384")]
    Ps384,
    #[serde(rename = "PS512")]
    Ps512,
    #[serde(rename = "ES256")]
    Es256,
    #[serde(rename = "ES384")]
    Es384,
    #[serde(rename = "ES512")]
    Es512,
    #[serde(rename = "EdDSA")]
    EdDsa,
}

impl From<SignatureAlgorithm> for SigningAlgorithm {
    fn from(algorithm: SignatureAlgorithm) -> Self {
        match algorithm {
            SignatureAlgorithm::Rs256 => Self::Rs256,
            SignatureAlgorithm::Rs384 => Self::Rs384,
            SignatureAlgorithm::Rs512 => Self::Rs512,
            SignatureAlgorithm::Ps256 => Self::Ps256,
            SignatureAlgorithm::Ps384 => Self::Ps384,
            SignatureAlgorithm::Ps512 => Self::Ps512,
            SignatureAlgorithm::Es256 => Self::Es256,
            SignatureAlgorithm::Es384 => Self::Es384,
            SignatureAlgorithm::Es512 => Self::Es512,
            SignatureAlgorithm::EdDsa => Self::EdDsa,
        }
    }
}

impl From<SigningAlgorithm> for SignatureAlgorithm {
    fn from(algorithm: SigningAlgorithm) -> Self {
        match algorithm {
            SigningAlgorithm::Rs256 => Self::Rs256,
            SigningAlgorithm::Rs384 => Self::Rs384,
            SigningAlgorithm::Rs512 => Self::Rs512,
            SigningAlgorithm::Ps256 => Self::Ps256,
            SigningAlgorithm::Ps384 => Self::Ps384,
            SigningAlgorithm::Ps512 => Self::Ps512,
            SigningAlgorithm::Es256 => Self::Es256,
            SigningAlgorithm::Es384 => Self::Es384,
            SigningAlgorithm::Es512 => Self::Es512,
            SigningAlgorithm::EdDsa => Self::EdDsa,
        }
    }
}
