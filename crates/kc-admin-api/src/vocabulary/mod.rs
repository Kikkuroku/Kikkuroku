//! Paths, parameters, JSON field names, limits and media types of the admin API.

pub mod segment;

/// JSON members of user federation providers and their mappers named in field errors.
pub mod federation {
    pub const NAME: &str = "name";
    pub const CONNECTION: &str = "connection";
    pub const BIND: &str = "bind";
    pub const PASSWORD: &str = "password";
    pub const USERS: &str = "users";
    pub const OBJECT_CLASSES: &str = "objectClasses";
    pub const ADMIN_ROLES: &str = "adminRoles";
    pub const MAPPER: &str = "mapper";
    pub const ROLE: &str = "role";
    pub const GROUP: &str = "group";
}

/// Realm setting groups, below [`segment::SETTINGS`].
pub mod settings {
    pub const LOGIN: &str = "login";
    pub const SESSIONS: &str = "sessions";
    pub const TOKENS: &str = "tokens";
    pub const BRUTE_FORCE: &str = "brute-force";
    pub const PASSWORD_POLICY: &str = "password-policy";
    pub const OTP_POLICY: &str = "otp-policy";
    pub const EVENTS: &str = "events";
    pub const ACR_LEVELS: &str = "acr-levels";
    pub const USER_PROFILE: &str = "user-profile";
    pub const DEFAULT_CLIENT_SCOPES: &str = "default-client-scopes";
    pub const DEFAULT_GROUPS: &str = "default-groups";
    pub const EMAIL: &str = "email";
    pub const ACCOUNT: &str = "account";
    pub const ADMIN: &str = "admin";
    pub const LOCALES: &str = "locales";
    pub const SECURITY_HEADERS: &str = "security-headers";
    pub const WEBAUTHN: &str = "webauthn";
    pub const OAUTH: &str = "oauth";
    pub const CLIENT_REGISTRATION: &str = "client-registration";
    pub const CLIENT_POLICIES: &str = "client-policies";
    pub const THEME: &str = "theme";
}

/// Path parameters read by name; the others are fields of the path structs capturing them.
pub mod param {
    pub const REALM: &str = "realm";
    pub const ORGANIZATION: &str = "organization";
    pub const USER: &str = "user";
    pub const GROUP: &str = "group";
    pub const CLIENT: &str = "client";
}

/// Route captures.
pub mod capture {
    /// Everything below a path.
    pub const REST: &str = "{*rest}";
    pub const REALM: &str = "{realm}";
    pub const CLIENT: &str = "{client}";
    pub const SCOPE: &str = "{scope}";
    pub const ROLE: &str = "{role}";
    pub const COMPOSITE: &str = "{composite}";
    pub const SUPERVISED: &str = "{supervised}";
    pub const LOCALE: &str = "{locale}";
    pub const IDENTITY_PROVIDER: &str = "{identityProvider}";
    pub const IDENTITY_PROVIDER_MAPPER: &str = "{identityProviderMapper}";
    pub const FEDERATION_PROVIDER: &str = "{federationProvider}";
    pub const FEDERATION_MAPPER: &str = "{federationMapper}";
    /// An identity provider by alias.
    pub const ALIAS: &str = "{alias}";
    pub const MESSAGE: &str = "{message}";
    /// An image of the realm's theme: `logo` or `panel`.
    pub const IMAGE: &str = "{image}";
    pub const GROUP: &str = "{group}";
    pub const USER: &str = "{user}";
    pub const CREDENTIAL: &str = "{credential}";
    pub const MAPPER: &str = "{mapper}";
    /// A realm's WebAssembly component, by name.
    pub const EXTENSION: &str = "{extension}";
    /// A module uploaded to a realm, by hash.
    pub const MODULE: &str = "{module}";
    pub const SESSION: &str = "{session}";
    pub const KEY: &str = "{key}";
    pub const FLOW: &str = "{flow}";
    pub const ACTION: &str = "{action}";
    pub const ORGANIZATION: &str = "{organization}";
    pub const INVITATION: &str = "{invitation}";
    pub const ACCESS: &str = "{access}";
    pub const POLICY: &str = "{policy}";
    pub const RESOURCE: &str = "{resource}";
    pub const PERMISSION: &str = "{permission}";
    /// A tenant managed by operators; `{tenant}` addresses the request's own tenant.
    pub const MANAGED_TENANT: &str = "{managedTenant}";
    /// The rest of the path, slashes included.
    pub const PATH: &str = "{*path}";
}

pub mod field;

/// What the admin API's OpenAPI document says of itself and its operations.
pub mod openapi {
    pub const TITLE: &str = "Kikkuroku admin API";
    pub const API_VERSION: &str = "v1";
    /// The `realm-management` roles an operation needs.
    pub const REQUIRED_ROLES: &str = "x-required-roles";
    /// Whose tokens reach an operation.
    pub const ADDRESSING: &str = "x-addressing";
}

/// OpenAPI tags grouping the operations of the admin API.
pub mod tag {
    pub const REALMS: &str = "realms";
    pub const SETTINGS: &str = "realm settings";
    pub const CLIENTS: &str = "clients";
    pub const CLIENT_SCOPES: &str = "client scopes";
    pub const REALM_ROLES: &str = "realm roles";
    pub const CLIENT_ROLES: &str = "client roles";
    pub const USERS: &str = "users";
    pub const CREDENTIALS: &str = "credentials";
    pub const SESSIONS: &str = "sessions and consents";
    pub const GROUPS: &str = "groups";
    pub const EVENTS: &str = "events";
    pub const KEYS: &str = "keys";
    pub const AUTHENTICATION: &str = "authentication";
    pub const ORGANIZATIONS: &str = "organizations";
    pub const TENANTS: &str = "tenants";
    pub const PERMISSIONS: &str = "fine-grained permissions";
    pub const AUTHORIZATION: &str = "authorization services";
    pub const LOCALIZATION: &str = "localization";
    pub const IDENTITY_PROVIDERS: &str = "identity providers";
    pub const USER_FEDERATION: &str = "user federation";
    pub const EXTENSIONS: &str = "extensions";
}

/// JSON members of policies and admin permissions named in field errors.
pub mod authz {
    pub const RULE: &str = "rule";
    pub const GRANT: &str = "grant";
    pub const POLICIES: &str = "policies";
    pub const TARGETS: &str = "targets";
    pub const ACCESS: &str = "access";
    pub const USERS: &str = "users";
    pub const CLIENTS: &str = "clients";
    pub const ROLES: &str = "roles";
    pub const GROUPS: &str = "groups";
    pub const ORGANIZATIONS: &str = "organizations";
    pub const CLIENT_SCOPES: &str = "client_scopes";
    pub const CLAIM: &str = "claim";
    pub const PROTECTS: &str = "protects";
    pub const RESOURCES: &str = "resources";
    pub const SCOPES: &str = "scopes";
    pub const PERMISSIONS: &str = "permissions";
    pub const TIME: &str = "time";
    pub const AGGREGATE: &str = "aggregate";
    pub const YEARS: &str = "years";
    pub const MONTHS: &str = "months";
    pub const DAYS_OF_MONTH: &str = "daysOfMonth";
    pub const HOURS: &str = "hours";
    pub const MINUTES: &str = "minutes";
}

pub mod violation;

pub mod document;

/// The extension points a realm's component implements, by the use naming it.
pub mod point {
    pub const PROTOCOL_MAPPER: &str = "protocol-mapper";
    pub const IDP_MAPPER: &str = "idp-mapper";
    pub const PROFILE_VALIDATOR: &str = "profile-validator";
    pub const AUTHENTICATOR: &str = "authenticator";
    pub const REQUIRED_ACTION: &str = "required-action";
}

/// File extensions of documents.
pub mod extension {
    pub const JSON: &str = "json";
    pub const YAML: [&str; 2] = ["yaml", "yml"];
}

/// Names the ids of imported entities are derived from, below their realm, client, parent group
/// or user; distinct from the names of built-in entities.
pub mod derivation {
    pub const SEPARATOR: &str = ":";
    pub const CLIENT_SCOPE: &str = "imported-client-scope";
    pub const CLIENT: &str = "imported-client";
    pub const REALM_ROLE: &str = "imported-realm-role";
    pub const CLIENT_ROLE: &str = "imported-client-role";
    pub const GROUP: &str = "imported-group";
    pub const USER: &str = "imported-user";
    pub const SERVICE_ACCOUNT: &str = "imported-service-account";
    pub const PASSWORD: &str = "imported-password";
    pub const POLICY: &str = "imported-policy";
    pub const PERMISSION: &str = "imported-permission";
    pub const IDENTITY_PROVIDER: &str = "imported-identity-provider";
    pub const IDENTITY_PROVIDER_MAPPER: &str = "imported-identity-provider-mapper";
    pub const ORGANIZATION: &str = "imported-organization";
    pub const RESOURCE_SCOPE: &str = "imported-resource-scope";
    pub const RESOURCE: &str = "imported-resource";
    pub const SERVER_POLICY: &str = "imported-server-policy";
    pub const RESOURCE_PERMISSION: &str = "imported-resource-permission";
    pub const EXTENSION: &str = "imported-extension";
}

/// Entity tags of `ETag` and `If-Match` (RFC 9110 section 8.8.3).
pub mod entity_tag {
    pub const QUOTE: char = '"';
    /// Prefix of a weak tag, which never matches `If-Match`.
    pub const WEAK: &str = "W/";
    /// `If-Match: *`: any current version.
    pub const ANY: &str = "*";
    /// Between the tags of an `If-Match` list.
    pub const LIST: char = ',';
}

pub mod separator {
    pub const PATH: &str = "/";
    /// Between an operation's method and path, as `PUT /admin/v1/realms/{realm}`.
    pub const OPERATION: &str = " ";
    /// Between an attribute's name and value in the `q` filter of user listings.
    pub const ATTRIBUTE: char = ':';
    /// Between the names a message lists.
    pub const LIST: &str = ", ";
}

pub mod limit;

pub mod media_type {
    /// Between the media ranges of `Accept`.
    pub const RANGES: char = ',';
    /// The parameter giving a media range's weight in `Accept`.
    pub const QUALITY: &str = "q=";
    /// The weight of a media range without one.
    pub const FULL_QUALITY: f32 = 1.0;
}

/// CORS (Fetch standard): browsers call the API from the origins of the browser admin UI.
pub mod cors {
    pub const ALLOWED_METHODS: &str = "GET, POST, PUT, DELETE";
    pub const ALLOWED_HEADERS: &str = "Authorization, Content-Type, If-Match";
    /// What the admin UI reads of answers besides the CORS-safelisted headers.
    pub const EXPOSED_HEADERS: &str = "Allow, ETag, Location, Retry-After, WWW-Authenticate";
    /// How long browsers may keep a preflight answer, in seconds.
    pub const MAX_AGE: &str = "3600";
}
