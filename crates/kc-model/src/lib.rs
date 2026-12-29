#![cfg_attr(
    test,
    allow(clippy::arithmetic_side_effects, reason = "tests fail by panicking")
)]

mod acr;
mod assurance;
mod authentication;
mod authentication_mark;
mod authentication_session;
pub mod authz;
mod certificate;
mod client;
mod client_address;
mod client_initial_access;
mod client_scope;
mod component;
mod context;
mod credential;
pub mod duration;
mod error;
pub mod escaped;
mod event;
mod extension;
mod federation;
mod group;
mod identity_provider;
mod ids;
mod instance;
mod job;
mod jwe;
mod key;
pub mod limits;
mod localized_texts;
mod names;
#[cfg(feature = "openapi")]
mod openapi;
mod organization;
mod outgoing_email;
mod outgoing_event;
mod protocol_mapper;
pub mod realm;
mod refresh_tokens;
mod required_action;
mod resolved_tenant;
pub mod resource_server;
mod revoked_token;
mod role;
mod saml_request;
mod secret;
mod serde_util;
mod session;
mod state;
mod tenant;
mod theme_image;
pub mod time;
mod user;
pub mod validation;
pub mod vocabulary;

use std::collections::BTreeMap;

pub use acr::{AcrLevels, RequestedAcr, RequestedLevel};
pub use assurance::{
    Assurance, AuthenticationLevel, AuthenticationLevels, AuthenticationMethod, UnknownMethod,
};
pub use authentication::{
    AuthenticationFlow, FlowKind, FlowStep, Requirement, StepAction, SubFlow,
};
pub use authentication_mark::AuthenticationMark;
pub use authentication_session::{
    ActionStatus, AuthenticationSession, AuthorizationRequest, FlowProgress, OidcRequest, Prompt,
    ProtocolRequest, RedirectUriSource, RequestedAction, ResponseMode, ResponseSigning, StepStatus,
};
pub use certificate::X509Certificate;
pub use client::{
    AccessTokenFormat, AccessTokenProfile, AssertionCipher, AssertionEncryption, BackchannelLogout,
    CertificateIdentity, Client, ClientAuthentication, ClientProtocol, ClientSecret, GrantType,
    HeadlessLogin, IdpInitiatedSso, JwksSource, NameIdFormat, NameIdPolicy, OidcSettings,
    PostLogoutRedirects, RequestSigning, ResponseBinding, SamlBinding, SamlEndpoints, SamlSettings,
    SignedParts, StoredSecret, WebOrigins,
};
pub use client::{
    CertificateBinding, ClientCiba, ClientEncryption, ClientRegistration, ExchangedRefreshTokens,
    ImpersonationExchange, RegistrationAccessToken, RegistrationAuth, RequestObjectRequirement,
    RequestObjects,
};
pub use client_address::ClientAddress;
pub use client_initial_access::{ClientInitialAccess, InitialAccessToken};
pub use client_scope::{ClientScope, ConsentScreen, ScopeBinding, ScopeParameter};
pub use component::{Component, ComponentConfig, CustomComponent};
pub use context::{EntityKind, RealmContext, RealmScoped, TenantContext, TenantScoped};
pub use credential::{
    AttestationFormat, AuthenticatorTransport, BackupState, CREDENTIAL_LABEL_LENGTH, Credential,
    CredentialCategory, CredentialData, CredentialKind, CredentialMultiplicity,
    MAX_CREDENTIAL_LABEL_CHARS, OtpCredential, OtpMode, WebAuthnCredential,
};
pub use error::ValidationError;
pub use event::{
    AdminActor, AdminEvent, AdminOperation, AdminResource, Event, EventKind, LoginEvent,
};
pub use extension::{ExtensionModule, ExtensionSettings, RealmExtension};
pub use federation::{
    FederationEditMode, FederationSync, GroupEntries, GroupMember, LdapAttribute, LdapBind,
    LdapBindName, LdapConnection, LdapDn, LdapFederation, LdapMapper, LdapMembership, LdapScope,
    LdapTransport, LdapUrl, LdapUsers, LdapVendor, MembershipEdits, MembershipSource,
    MembershipTarget, NamePattern, NameRule, Nesting, NewUsers, Selection, StatusChecks,
};
pub use group::Group;
pub use identity_provider::{
    AdminRoleMapping, AssertionGrantSettings, AssertionGrants, AssertionReplay,
    AssertionTokenExpiry, AssertionTrust, ClaimCondition, CustomProvider,
    DEFAULT_ASSERTION_LIFETIME, IdentityProvider, IdentityProviderConfig, IdentityProviderMapper,
    IdpClaimToAttribute, IdpClaimToRole, IdpClaimsToGroup, IdpHardcodedAttribute,
    IdpHardcodedGroup, IdpHardcodedRole, IdpHardcodedSessionNote, IdpMapping, IdpUsernameTemplate,
    LoginVisibility, OAuth2Endpoints, OAuth2ProviderConfig, OidcEndpoints, OidcProviderConfig,
    ProviderClientAuthentication, ProviderEndpoints, ProviderLogout, ProviderPrompt,
    ProviderResponseMode, ProviderSignatures, SamlPrincipal, SamlProviderConfig, SamlService,
    SignedRequests, SyncMode, TemplatePart, TokenParameters, Transformation, UserClaims,
    UsernameTemplate, ValueMatching,
};
pub use ids::*;
pub use instance::{CheckStatus, InstanceCheck, InstanceReport};
pub use job::{JobLease, JobName};
pub use jwe::{ContentEncryptionAlgorithm, JweAlgorithms, KeyManagementAlgorithm};
pub use key::{
    EncryptionAlgorithm, KeyAlgorithm, KeyMaterial, KeyStatus, RealmKey, RealmKeyAlgorithm,
};
pub use localized_texts::LocalizedTexts;
pub use names::{
    AcrValue, Alias, AttributeName, ClientIdentifier, DomainName, Email, GroupName, Locale,
    MapperName, MessageKey, ModuleHash, PermissionName, PolicyName, ProviderId, RealmName,
    ResourceIndicator, ResourceName, ResourceScopeName, ResourceType, ResourceUri, RoleName,
    ScopeName, TenantName, Username, WebOrigin,
};
pub use organization::{
    IdentityProviderLink, InvitationStatus, InvitationTarget, MembershipType, Organization,
    OrganizationAdmin, OrganizationDomain, OrganizationInvitation, OrganizationMember,
    OrganizationTheme,
};
pub use outgoing_email::OutgoingEmail;
pub use outgoing_event::OutgoingEvent;
pub use protocol_mapper::{
    AttributeNameFormat, AttributeValues, Audience, AudienceClaim, Claim, ClaimPath, ClaimType,
    ClientRolesClaim, CustomMapping, GroupsClaim, HardcodedClaim, HardcodedRole, MapperContainer,
    Mapping, MappingReference, OrganizationDetail, OrganizationFormat, OrganizationsClaim,
    ProtocolMapper, ProtocolMappers, RealmRolesClaim, RoleClaims, RoleRename, SamlAttribute,
    SamlAttributeMapping, SamlValue, ScopeContainer, SessionNoteClaim, TokenTarget, UserClaim,
    UserField,
};
pub use realm::Realm;
pub use refresh_tokens::{MAX_TOKEN_FAMILIES, PresentedToken, RefreshTokenState, TokenFamily};
pub use required_action::RequiredAction;
pub use resolved_tenant::ResolvedTenant;
pub use revoked_token::RevokedToken;
pub use role::{Role, RoleContainer};
pub use saml_request::{AuthnContextComparison, RequestedAuthnContext, SamlAuthnRequest};
pub use secret::{
    MIN_PROVIDED_SECRET_CHARS, ProvidedSecret, REDACTED, SealingError, Secret, SecretHash,
    SecretSealing, with_sealing,
};
pub use session::{
    ActorHome, BrokerSession, ClientSession, Impersonation, MAX_USER_AGENT_CHARS, SessionKind,
    SessionOrigin, SignIn, UserAgent, UserSession,
};
pub use state::{LoginFailures, SingleUseEntry};
pub use tenant::{AliasMode, Tenant, TenantAddress, TenantDomains};
pub use theme_image::{ImageDigest, ImageOwner, ImageSlot, ImageType, ThemeImage};
pub use user::{
    FederatedIdentity, FederationLink, GrantOwner, User, UserConsent, UserEmail, UserOrigin,
};
pub use validation::{
    FieldPath, Invalid, Length, NotBlank, Range, Refusals, Refused, Rule, Validated, Violation,
};

pub type Timestamp = chrono::DateTime<chrono::Utc>;
pub use limits::{ComponentShare, Limit, Quota, Quotas, RequestRate, TenantLimits};
pub use time::SaturatingTime;

pub type StringMap = BTreeMap<String, String>;

/// Secrets by name.
pub type SecretMap = BTreeMap<String, Secret>;

pub type Attributes = BTreeMap<String, Vec<String>>;
