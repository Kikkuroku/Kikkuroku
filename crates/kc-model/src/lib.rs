mod authentication;
mod client;
mod client_scope;
mod component;
mod context;
mod credential;
mod error;
mod group;
mod identity_provider;
mod ids;
mod names;
mod organization;
mod protocol_mapper;
pub mod realm;
mod required_action;
mod role;
mod secret;
mod serde_util;
mod tenant;
mod user;

use std::collections::BTreeMap;

pub use authentication::{
    AuthenticationFlow, FlowKind, FlowStep, Requirement, StepAction, SubFlow,
};
pub use client::{
    BackchannelLogout, Client, ClientAuthentication, ClientProtocol, ClientSecret, GrantType,
    JwksSource, OidcSettings, StoredSecret, WebOrigins,
};
pub use client_scope::{ClientScope, ConsentScreen, ScopeBinding};
pub use component::Component;
pub use context::{EntityKind, RealmContext, RealmScoped, TenantContext, TenantScoped};
pub use credential::{
    Credential, CredentialData, CredentialKind, OtpCredential, OtpMode, WebAuthnCredential,
};
pub use error::ValidationError;
pub use group::Group;
pub use identity_provider::{IdentityProvider, IdentityProviderMapper, LoginVisibility, SyncMode};
pub use ids::*;
pub use names::{
    Alias, ClientIdentifier, DomainName, Email, GroupName, Locale, ProviderId, RealmName, RoleName,
    ScopeName, TenantName, Username, WebOrigin,
};
pub use organization::{
    IdentityProviderLink, MembershipType, Organization, OrganizationDomain, OrganizationMember,
};
pub use protocol_mapper::{ProtocolMapper, ProtocolMappers};
pub use realm::Realm;
pub use required_action::RequiredAction;
pub use role::{Role, RoleContainer};
pub use secret::{Secret, SecretHash};
pub use tenant::Tenant;
pub use user::{FederatedIdentity, User, UserConsent, UserEmail, UserOrigin};

pub type Timestamp = chrono::DateTime<chrono::Utc>;

pub type StringMap = BTreeMap<String, String>;

pub type Attributes = BTreeMap<String, Vec<String>>;
