use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ids::{RealmId, TenantId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TenantContext {
    tenant_id: TenantId,
}

impl TenantContext {
    #[must_use]
    pub const fn new(tenant_id: TenantId) -> Self {
        Self { tenant_id }
    }

    #[must_use]
    pub const fn tenant_id(self) -> TenantId {
        self.tenant_id
    }

    #[must_use]
    pub const fn realm(self, realm_id: RealmId) -> RealmContext {
        RealmContext {
            tenant_id: self.tenant_id,
            realm_id,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RealmContext {
    tenant_id: TenantId,
    realm_id: RealmId,
}

impl RealmContext {
    #[must_use]
    pub const fn tenant(self) -> TenantContext {
        TenantContext::new(self.tenant_id)
    }

    #[must_use]
    pub const fn tenant_id(self) -> TenantId {
        self.tenant_id
    }

    #[must_use]
    pub const fn realm_id(self) -> RealmId {
        self.realm_id
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EntityKind {
    Tenant,
    Realm,
    Client,
    ClientScope,
    Role,
    Group,
    User,
    Credential,
    FederatedIdentity,
    UserConsent,
    IdentityProvider,
    IdentityProviderMapper,
    Organization,
    OrganizationMember,
    AuthenticationFlow,
    RequiredAction,
    Component,
    Extension,
    ExtensionModule,
    OrganizationInvitation,
    ClientInitialAccess,
    RevokedToken,
    LocalizedTexts,
    ThemeImage,
    RealmKey,
    UserSession,
    ClientSession,
    SingleUseEntry,
    LoginFailures,
    LoginEvent,
    AdminEvent,
    AuthenticationSession,
    Policy,
    AdminPermission,
    Resource,
    ResourceScope,
    ResourcePermission,
    OutgoingEmail,
    OutgoingEvent,
    JobLease,
    TransactionGuard,
    InstanceReport,
}

impl EntityKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::Realm => "realm",
            Self::Client => "client",
            Self::ClientScope => "client scope",
            Self::Role => "role",
            Self::Group => "group",
            Self::User => "user",
            Self::Credential => "credential",
            Self::FederatedIdentity => "federated identity",
            Self::UserConsent => "user consent",
            Self::IdentityProvider => "identity provider",
            Self::IdentityProviderMapper => "identity provider mapper",
            Self::Organization => "organization",
            Self::OrganizationMember => "organization member",
            Self::AuthenticationFlow => "authentication flow",
            Self::RequiredAction => "required action",
            Self::Component => "component",
            Self::Extension => "extension",
            Self::ExtensionModule => "extension module",
            Self::OrganizationInvitation => "organization invitation",
            Self::ClientInitialAccess => "client initial access",
            Self::RevokedToken => "revoked token",
            Self::LocalizedTexts => "localized texts",
            Self::ThemeImage => "theme image",
            Self::RealmKey => "realm key",
            Self::UserSession => "user session",
            Self::ClientSession => "client session",
            Self::SingleUseEntry => "single-use entry",
            Self::LoginFailures => "login failures",
            Self::LoginEvent => "login event",
            Self::AdminEvent => "admin event",
            Self::AuthenticationSession => "authentication session",
            Self::Policy => "policy",
            Self::AdminPermission => "admin permission",
            Self::Resource => "resource",
            Self::ResourceScope => "resource scope",
            Self::ResourcePermission => "resource permission",
            Self::OutgoingEmail => "outgoing e-mail",
            Self::OutgoingEvent => "outgoing event",
            Self::JobLease => "job lease",
            Self::TransactionGuard => "transaction guard",
            Self::InstanceReport => "instance report",
        }
    }
}

impl fmt::Display for EntityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

pub trait TenantScoped {
    const KIND: EntityKind;

    fn tenant_id(&self) -> TenantId;

    fn tenant_context(&self) -> TenantContext {
        TenantContext::new(self.tenant_id())
    }
}

pub trait RealmScoped: TenantScoped {
    fn realm_id(&self) -> RealmId;

    fn realm_context(&self) -> RealmContext {
        self.tenant_context().realm(self.realm_id())
    }
}

macro_rules! impl_realm_scoped {
    ($($ty:ty => $kind:ident),* $(,)?) => {$(
        impl $crate::context::TenantScoped for $ty {
            const KIND: $crate::context::EntityKind = $crate::context::EntityKind::$kind;

            fn tenant_id(&self) -> $crate::ids::TenantId {
                self.tenant_id
            }
        }

        impl $crate::context::RealmScoped for $ty {
            fn realm_id(&self) -> $crate::ids::RealmId {
                self.realm_id
            }
        }
    )*};
}

pub(crate) use impl_realm_scoped;
