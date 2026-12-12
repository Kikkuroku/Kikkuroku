//! Tables and columns of the migrations, as `sea-query` identifiers.

use sea_query::Iden;

/// A table; `TABLE` names it, the other values its columns.
pub(crate) trait Table: Iden + Copy + Send + Sync + 'static {
    const TABLE: Self;
}

/// A table owned by a realm (the realms table itself: its `id` is the realm id).
pub(crate) trait RealmTable: Table {
    const TENANT_ID: Self;
    const REALM_ID: Self;
}

/// A realm table whose rows have their own `id`.
pub(crate) trait Keyed: RealmTable {
    const ID: Self;
}

macro_rules! realm_tables {
    ($($table:ident { $($column:ident),* $(,)? })*) => {$(
        #[derive(Debug, Clone, Copy, Iden)]
        pub(crate) enum $table {
            Table,
            TenantId,
            RealmId,
            $($column),*
        }

        impl Table for $table {
            const TABLE: Self = Self::Table;
        }

        impl RealmTable for $table {
            const TENANT_ID: Self = Self::TenantId;
            const REALM_ID: Self = Self::RealmId;
        }
    )*};
}

macro_rules! keyed {
    ($($table:ident),* $(,)?) => {$(
        impl Keyed for $table {
            const ID: Self = Self::Id;
        }
    )*};
}

/// The tenants' data keys, wrapped (`0027_data_keys`).
#[derive(Debug, Clone, Copy, Iden)]
pub(crate) enum DataKeys {
    Table,
    TenantId,
    Version,
    KekId,
    Wrapped,
}

impl Table for DataKeys {
    const TABLE: Self = Self::Table;
}

/// Rows transactions take turns on (`0037_transaction_guards`).
#[derive(Debug, Clone, Copy, Iden)]
pub(crate) enum TransactionGuards {
    Table,
    TenantId,
    Key,
    Turns,
}

impl Table for TransactionGuards {
    const TABLE: Self = Self::Table;
}

/// The migrations applied, as `sqlx` records them.
#[derive(Debug, Clone, Copy, Iden)]
pub(crate) enum SqlxMigrations {
    #[iden = "_sqlx_migrations"]
    Table,
    Version,
    Checksum,
    Success,
}

/// Leases of the jobs one instance runs at a time (`0028_job_leases`).
#[derive(Debug, Clone, Copy, Iden)]
pub(crate) enum JobLeases {
    Table,
    Job,
    Holder,
    ExpiresAt,
}

impl Table for JobLeases {
    const TABLE: Self = Self::Table;
}

/// What the instances last reported of themselves (`0039_instance_reports`).
#[derive(Debug, Clone, Copy, Iden)]
pub(crate) enum InstanceReports {
    Table,
    Instance,
    ReportedAt,
    Data,
}

impl Table for InstanceReports {
    const TABLE: Self = Self::Table;
}

#[derive(Debug, Clone, Copy, Iden)]
pub(crate) enum Tenants {
    Table,
    Id,
    Name,
    DisplayName,
    Enabled,
    Limits,
    CreatedAt,
}

#[derive(Debug, Clone, Copy, Iden)]
pub(crate) enum Realms {
    Table,
    TenantId,
    Id,
    Name,
    DisplayName,
    Enabled,
    OrganizationsEnabled,
    Settings,
    DefaultRoleId,
    BrowserFlow,
    RegistrationFlow,
    ResetCredentialsFlow,
    ClientAuthenticationFlow,
    FirstBrokerLoginFlow,
}

impl Table for Tenants {
    const TABLE: Self = Self::Table;
}

#[derive(Debug, Clone, Copy, Iden)]
pub(crate) enum TenantDomains {
    Table,
    Domain,
    TenantId,
    Role,
}

impl Table for TenantDomains {
    const TABLE: Self = Self::Table;
}

impl Table for Realms {
    const TABLE: Self = Self::Table;
}

impl RealmTable for Realms {
    const TENANT_ID: Self = Self::TenantId;
    const REALM_ID: Self = Self::Id;
}

realm_tables! {
    AuthenticationFlows { Id, Alias, Settings }
    Components { Id, ParentId, Name, ProviderType, Provider, Config }
    Extensions { Id, Name, Module, Enabled, Settings, CreatedAt, UpdatedAt }
    ExtensionModules { Hash, Bytes, CreatedAt }
    Clients { Id, ClientId, Settings, BrowserFlow }
    ClientScopes { Id, Name, Settings }
    Roles { Id, ClientId, Name, Description, Attributes }
    RoleComposites { RoleId, CompositeId }
    RoleSupervisions { RoleId, SupervisedId }
    ClientScopeBindings { ClientId, ScopeId, Binding }
    ClientRoleScopeMappings { ClientId, RoleId }
    ScopeRoleMappings { ScopeId, RoleId }
    IdentityProviders { Id, Alias, DisplayName, Settings, FirstBrokerLoginFlow, PostBrokerLoginFlow }
    IdentityProviderMappers { Id, IdentityProvider, Name, Settings }
    Organizations { Id, Name, Alias, Settings }
    OrganizationDomains { Domain, OrganizationId, Verified, IdentityProviderId, AutoRedirect }
    OrganizationIdentityProviders { OrganizationId, IdentityProviderId, AutoMembership, MembershipType }
    Groups { Id, ParentId, OrganizationId, Name, Description, Attributes }
    GroupRoleMappings { GroupId, RoleId }
    Users {
        Id, Username, Email, EmailVerified, EmailKey, FirstName, LastName, Enabled,
        FederationComponentId, FederationExternalId, ServiceAccountClientId, Attributes,
        RequiredActions, RevokedBefore, CreatedAt,
    }
    UserRoleMappings { UserId, RoleId, OwnerIdentityProvider, OwnerFederation }
    UserGroupMemberships { UserId, GroupId, OwnerIdentityProvider, OwnerFederation }
    OrganizationMembers { OrganizationId, UserId, MembershipType, Admin }
    Credentials { Id, UserId, Kind, Label, Data, CreatedAt, Version, WebauthnId }
    FederatedIdentities { UserId, IdentityProvider, Subject, Username, Token }
    UserConsents { UserId, ClientId, GrantedAt, UpdatedAt }
    UserConsentScopes { UserId, ClientId, ScopeId }
    RequiredActions { Id, Alias, Name, Priority, Settings }
    RealmDefaultGroups { GroupId }
    RealmDefaultClientScopes { ScopeId, Binding }
    OrganizationInvitations {
        Id, OrganizationId, Email, FirstName, LastName, ClientId, RedirectUri, CreatedAt,
        ExpiresAt
    }
    ClientInitialAccess { Id, Secret, CreatedAt, ExpiresAt, Count, Remaining }
    RevokedTokens { TokenId, ExpiresAt }
    LocalizedTexts { Locale, Texts }
    ThemeImages { OrganizationId, Digest, ImageType, Content }
    RealmKeys { Id, Kid, Algorithm, Status, Priority, Material, Certificate, CreatedAt }
    UserSessions {
        Id, UserId, Kind, StartedAt, AuthenticatedAt, ExpiresAt, State, BrokerProvider,
        BrokerSessionId, BrokerSubject
    }
    ClientSessions { UserSessionId, ClientId, StartedAt, ExpiresAt, State }
    SingleUseEntries { Key, Value, ExpiresAt }
    LoginFailures { UserId, State }
    LoginEvents { Id, Time, Kind, UserId, ClientId, Data }
    AdminEvents { Id, Time, Operation, Resource, ActorUserId, Data }
    AuthenticationSessions { Id, Browser, ClientId, UserId, State, CreatedAt, ExpiresAt, Version }
    Policies { Id, Name, Data }
    PolicyMembers { AggregateId, MemberId }
    AdminPermissions { Id, Name, Data }
    AdminPermissionPolicies { PermissionId, PolicyId }
    ResourceScopes { ServerId, Id, Name, Data }
    Resources { ServerId, Id, Name, Data }
    ResourceScopeBindings { ServerId, ResourceId, ScopeId }
    ServerPolicies { ServerId, Id, Name, Data }
    ServerPolicyMembers { ServerId, AggregateId, MemberId }
    ResourcePermissions { ServerId, Id, Name, Data }
    ResourcePermissionPolicies { ServerId, PermissionId, PolicyId }
    OutgoingEmails {
        Id, Recipient, Subject, TextBody, HtmlBody, Attempts, NextAttemptAt, LastError,
        CreatedAt, Version
    }
    OutgoingEvents {
        Id, Sink, Event, Attempts, NextAttemptAt, LastError, CreatedAt, Version
    }
}

keyed!(
    AuthenticationFlows,
    Components,
    Extensions,
    Clients,
    ClientScopes,
    Roles,
    IdentityProviders,
    IdentityProviderMappers,
    Organizations,
    Groups,
    Users,
    Credentials,
    RequiredActions,
    OrganizationInvitations,
    ClientInitialAccess,
    RealmKeys,
    UserSessions,
    LoginEvents,
    AdminEvents,
    AuthenticationSessions,
    Policies,
    AdminPermissions,
    ResourceScopes,
    Resources,
    ServerPolicies,
    ResourcePermissions,
    OutgoingEmails,
    OutgoingEvents,
);

/// A table of what resource servers own; `SERVER_ID` names the server.
pub(crate) trait Served: Keyed {
    const SERVER_ID: Self;
}

macro_rules! served {
    ($($table:ident),* $(,)?) => {$(
        impl Served for $table {
            const SERVER_ID: Self = Self::ServerId;
        }
    )*};
}

served!(
    ResourceScopes,
    Resources,
    ServerPolicies,
    ResourcePermissions
);

impl Keyed for Realms {
    const ID: Self = Self::Id;
}

/// PostgreSQL functions without a `sea-query` counterpart.
#[derive(Debug, Clone, Copy, Iden)]
pub(crate) enum Function {
    JsonbAgg,
    JsonbObjectAgg,
    JsonbBuildObject,
    SetConfig,
    PgNotify,
    PgIsInRecovery,
    RowSecurityActive,
    ClockTimestamp,
    Strpos,
    ConvertTo,
    OctetLength,
}

/// Columns PostgreSQL keeps for every row.
#[derive(Debug, Clone, Copy, Iden)]
pub(crate) enum System {
    /// The place of a row version in its table.
    Ctid,
}

/// Types values are cast to.
#[derive(Debug, Clone, Copy, Iden)]
pub(crate) enum Cast {
    Tid,
    Text,
    Timestamptz,
}

/// Names of computed columns and common table expressions.
#[derive(Debug, Clone, Copy, Iden)]
pub(crate) enum Derived {
    Result,
    /// A row's place in its table, as text.
    Position,
    Ancestors,
    Depth,
    /// Whether a row of a tree walk repeats a node the walk already passed.
    Looped,
    /// The nodes a tree walk passed.
    Walked,
}

/// A table forming a tree through `parent_id`.
pub(crate) trait Tree: Keyed {
    const PARENT_ID: Self;
}

impl Tree for Groups {
    const PARENT_ID: Self = Self::ParentId;
}

impl Tree for Components {
    const PARENT_ID: Self = Self::ParentId;
}

/// A table whose rows hold secrets.
pub(crate) trait SecretTable: Table {
    /// The columns that name a row within its tenant; a secret is sealed for their values.
    const ROW_KEY: &'static [Self];
}

impl SecretTable for Realms {
    const ROW_KEY: &'static [Self] = &[Self::Id];
}

impl SecretTable for IdentityProviders {
    const ROW_KEY: &'static [Self] = &[Self::Id];
}

impl SecretTable for Components {
    const ROW_KEY: &'static [Self] = &[Self::Id];
}

impl SecretTable for Extensions {
    const ROW_KEY: &'static [Self] = &[Self::Id];
}

impl SecretTable for Credentials {
    const ROW_KEY: &'static [Self] = &[Self::Id];
}

impl SecretTable for RealmKeys {
    const ROW_KEY: &'static [Self] = &[Self::Id];
}

impl SecretTable for AuthenticationSessions {
    const ROW_KEY: &'static [Self] = &[Self::Id];
}

impl SecretTable for OutgoingEmails {
    const ROW_KEY: &'static [Self] = &[Self::Id];
}

impl SecretTable for FederatedIdentities {
    const ROW_KEY: &'static [Self] = &[Self::UserId, Self::IdentityProvider];
}

/// The row proposed for insertion in `ON CONFLICT DO UPDATE`.
#[derive(Debug, Clone, Copy, Iden)]
pub(crate) enum Excluded {
    Table,
}
