use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::context::{RealmContext, RealmScoped, impl_realm_scoped};
use crate::ids::{ClientId, EventId, RealmId, TenantId, UserId, UserSessionId};
use crate::names::ClientIdentifier;
use crate::{StringMap, Timestamp};

/// Something that happened during login or token handling. Events outlive the users, clients
/// and sessions they mention; only realm deletion removes them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginEvent {
    pub id: EventId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub time: Timestamp,
    pub kind: EventKind,
    pub client_id: Option<ClientIdentifier>,
    pub user_id: Option<UserId>,
    pub session_id: Option<UserSessionId>,
    pub ip_address: Option<IpAddr>,
    pub error: Option<String>,
    pub details: StringMap,
}

impl LoginEvent {
    #[must_use]
    pub fn new(id: EventId, realm: RealmContext, kind: EventKind, time: Timestamp) -> Self {
        Self {
            id,
            tenant_id: realm.tenant_id(),
            realm_id: realm.realm_id(),
            time,
            kind,
            client_id: None,
            user_id: None,
            session_id: None,
            ip_address: None,
            error: None,
            details: StringMap::new(),
        }
    }

    #[must_use]
    pub fn for_user(self, user_id: UserId) -> Self {
        Self {
            user_id: Some(user_id),
            ..self
        }
    }

    #[must_use]
    pub fn for_client(self, client_id: ClientIdentifier) -> Self {
        Self {
            client_id: Some(client_id),
            ..self
        }
    }

    #[must_use]
    pub fn in_session(self, session_id: UserSessionId) -> Self {
        Self {
            session_id: Some(session_id),
            ..self
        }
    }

    #[must_use]
    pub fn from_ip(self, ip_address: IpAddr) -> Self {
        Self {
            ip_address: Some(ip_address),
            ..self
        }
    }

    #[must_use]
    pub fn failed(self, error: impl Into<String>) -> Self {
        Self {
            error: Some(error.into()),
            ..self
        }
    }

    #[must_use]
    pub fn with_detail(self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let details = self
            .details
            .into_iter()
            .chain([(key.into(), value.into())])
            .collect();
        Self { details, ..self }
    }
}

impl_realm_scoped!(LoginEvent => LoginEvent);

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EventKind {
    Login,
    Logout,
    Register,
    CodeToToken,
    RefreshToken,
    ClientLogin,
    IntrospectToken,
    RevokeToken,
    TokenExchange,
    /// An impersonation link started a browser session of the user for someone else.
    Impersonate,
    /// A client exchanged an identity provider's assertion for tokens (RFC 7523).
    JwtAuthorizationGrant,
    /// A client obtained a resource server's permissions (`uma-ticket`).
    PermissionToken,
    UserInfoRequest,
    UpdatePassword,
    UpdateProfile,
    /// The user was asked to complete a profile the realm's user profile no longer accepts.
    VerifyProfile,
    UpdateEmail,
    UpdateTotp,
    RemoveTotp,
    /// The user set up a credential other than a password.
    UpdateCredential,
    /// The user removed one of their credentials.
    RemoveCredential,
    /// The user deleted their own account.
    DeleteAccount,
    VerifyEmail,
    SendVerifyEmail,
    ResetPassword,
    SendResetPassword,
    IdentityProviderLogin,
    /// A first broker login sent the link confirming that an account is the user's.
    SendIdentityProviderLink,
    FederatedIdentityLink,
    RemoveFederatedIdentity,
    /// A client retrieved a user's stored tokens of an identity provider.
    RetrieveProviderToken,
    GrantConsent,
    RevokeGrant,
    UserDisabledByTemporaryLockout,
    UserDisabledByPermanentLockout,
    /// The user became a member of an organization.
    JoinOrganization,
    /// The user's membership in an organization ended.
    LeaveOrganization,
    /// A login whose authentication session expired started over from its restart cookie.
    RestartAuthentication,
    /// A client pushed an authorization request (RFC 9126).
    PushedAuthorizationRequest,
    /// A client registered itself (RFC 7591).
    ClientRegister,
    /// A registered client changed its metadata (RFC 7592).
    ClientUpdate,
    /// A registered client removed itself (RFC 7592).
    ClientDelete,
    /// The outbox gave up on an e-mail; recorded only as a failure.
    SendEmail,
}

/// A change made through the admin API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminEvent {
    pub id: EventId,
    pub tenant_id: TenantId,
    pub realm_id: RealmId,
    pub time: Timestamp,
    pub operation: AdminOperation,
    pub resource: AdminResource,
    /// Path of the resource below the realm, e.g. `clients/{id}`.
    pub resource_path: String,
    /// The submitted representation, when the realm stores representations.
    pub representation: Option<String>,
    pub actor: AdminActor,
    pub error: Option<String>,
}

impl_realm_scoped!(AdminEvent => AdminEvent);

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminOperation {
    Create,
    Update,
    Delete,
    Action,
}

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AdminResource {
    Realm,
    Client,
    ClientScope,
    ProtocolMapper,
    Role,
    Group,
    User,
    Credential,
    /// A user's failed logins, kept for brute-force protection.
    UserLoginFailure,
    /// A role granted to a user or a group.
    RoleMapping,
    /// A role a client or client scope lets into tokens.
    ScopeMapping,
    /// A user's membership in a group.
    GroupMembership,
    UserSession,
    IdentityProvider,
    IdentityProviderMapper,
    Organization,
    /// A user's membership in an organization.
    OrganizationMembership,
    /// An invitation into an organization.
    OrganizationInvitation,
    /// An authorization policy of the realm.
    AuthorizationPolicy,
    /// A fine-grained admin permission.
    AdminPermission,
    /// A client's settings as resource server.
    AuthorizationResourceServer,
    /// A resource of a resource server.
    AuthorizationResource,
    /// A scope of a resource server.
    AuthorizationScope,
    /// A permission of a resource server.
    AuthorizationPermission,
    AuthenticationFlow,
    RequiredAction,
    Component,
    RealmKey,
    /// A tenant of the installation; recorded in the system tenant's admin realm.
    Tenant,
    /// An initial access token for dynamic client registration.
    ClientInitialAccess,
    /// The realm's texts of one locale.
    RealmLocalization,
    /// A user's account at an identity provider.
    FederatedIdentity,
    /// A WebAssembly component installed in the realm, or a module uploaded for one.
    Extension,
}

/// Who performed an admin operation; admins may act on realms other than their own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminActor {
    pub realm_id: RealmId,
    pub client_id: Option<ClientId>,
    pub user_id: Option<UserId>,
    pub ip_address: Option<IpAddr>,
}

/// A login or an admin event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "event", rename_all = "snake_case")]
pub enum Event {
    Login(LoginEvent),
    Admin(AdminEvent),
}

impl Event {
    #[must_use]
    pub fn id(&self) -> EventId {
        match self {
            Self::Login(event) => event.id,
            Self::Admin(event) => event.id,
        }
    }

    #[must_use]
    pub fn time(&self) -> Timestamp {
        match self {
            Self::Login(event) => event.time,
            Self::Admin(event) => event.time,
        }
    }

    /// The realm the event happened in.
    #[must_use]
    pub fn realm(&self) -> RealmContext {
        match self {
            Self::Login(event) => event.realm_context(),
            Self::Admin(event) => event.realm_context(),
        }
    }
}
