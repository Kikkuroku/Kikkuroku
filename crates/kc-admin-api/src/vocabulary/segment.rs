//! Route segments.

pub const ADMIN: &str = "admin";
pub const VERSION: &str = "v1";
pub const REALMS: &str = "realms";
pub const SETTINGS: &str = "settings";
pub const CLIENTS: &str = "clients";
pub const SAML_METADATA: &str = "saml-metadata";
pub const SECRET: &str = "secret";
pub const CLIENT_SCOPES: &str = "client-scopes";
pub const PROTOCOL_MAPPERS: &str = "protocol-mappers";
pub const SCOPE_MAPPINGS: &str = "scope-mappings";
pub const REALM_IMPORTS: &str = "realm-imports";
pub const TENANT_IMPORTS: &str = "tenant-imports";
pub const TENANTS: &str = "tenants";
pub const CLIENT_INITIAL_ACCESS: &str = "client-initial-access";
pub const QUERY: &str = "query";
pub const IMPORTS: &str = "imports";
pub const DOCUMENT: &str = "document";
pub const ROLES: &str = "roles";
pub const COMPOSITES: &str = "composites";
pub const SUPERVISED: &str = "supervised";
pub const GROUPS: &str = "groups";
pub const CHILDREN: &str = "children";
pub const MEMBERS: &str = "members";
pub const ROLE_MAPPINGS: &str = "role-mappings";
pub const EFFECTIVE: &str = "effective";
/// Below effective role mappings: the ways each role is held.
pub const ORIGINS: &str = "origins";
pub const USERS: &str = "users";
pub const IMPERSONATION: &str = "impersonation";
pub const COUNT: &str = "count";
pub const PASSWORD: &str = "password";
pub const PASSWORD_HASH: &str = "password-hash";
pub const EVENTS: &str = "events";
pub const CREDENTIALS: &str = "credentials";
pub const LABEL: &str = "label";
pub const LOGIN_FAILURES: &str = "login-failures";
pub const SESSIONS: &str = "sessions";
pub const CONSENTS: &str = "consents";
pub const KEYS: &str = "keys";
pub const ROTATIONS: &str = "rotations";
pub const AUTHENTICATION: &str = "authentication";
pub const FLOWS: &str = "flows";
pub const COPIES: &str = "copies";
pub const BINDINGS: &str = "bindings";
pub const REQUIRED_ACTIONS: &str = "required-actions";
pub const PROVIDERS: &str = "providers";
pub const ORGANIZATIONS: &str = "organizations";
pub const ADMINISTRATION: &str = "administration";
pub const INVITATIONS: &str = "invitations";
pub const RESENDS: &str = "resends";
/// Below a user: e-mails asking them to complete required actions.
pub const EXECUTE_ACTIONS_EMAILS: &str = "execute-actions-emails";
/// Below a user: e-mails asking them to verify their address.
pub const VERIFICATION_EMAILS: &str = "verification-emails";
/// Test e-mails through the realm's mail settings.
pub const EMAIL_TESTS: &str = "email-tests";
pub const PROFILE: &str = "profile";
pub const TOKEN_PREVIEW: &str = "token-preview";
pub const SERVICE_ACCOUNT_USER: &str = "service-account-user";
pub const GROUP_BY_PATH: &str = "group-by-path";
pub const ADMIN_EVENTS: &str = "admin-events";
pub const VALIDATE: &str = "validate";
pub const POLICIES: &str = "policies";
pub const PERMISSIONS: &str = "permissions";
/// Below a client: its authorization as resource server.
pub const AUTHORIZATION: &str = "authorization";
pub const RESOURCES: &str = "resources";
pub const SCOPES: &str = "scopes";
/// Below a client's authorization: what its permissions decide for a user.
pub const EVALUATIONS: &str = "evaluations";
pub const LOCALIZATION: &str = "localization";
pub const SERVER_INFO: &str = "server-info";
/// Below a tenant: what it holds against its quotas.
pub const USAGE: &str = "usage";
/// Below the system tenant: the instances sharing the storage.
pub const CLUSTER: &str = "cluster";
/// Below a realm: who calls and what they hold there.
pub const ME: &str = "me";
/// Below a realm: whether the caller may perform operations, without performing them.
pub const PERMISSION_CHECKS: &str = "permission-checks";
pub const IDENTITY_PROVIDERS: &str = "identity-providers";
pub const MAPPERS: &str = "mappers";
pub const FEDERATED_IDENTITIES: &str = "federated-identities";
pub const USER_FEDERATION: &str = "user-federation";
/// Below a federation provider: checks that the provider can be reached.
pub const CHECKS: &str = "checks";
/// Below a federation provider: imports and refreshes of its users.
pub const SYNCS: &str = "syncs";
/// Below a federation provider: making its users local ones.
pub const UNLINKS: &str = "unlinks";
/// The WebAssembly components installed in a realm.
pub const EXTENSIONS: &str = "extensions";
/// The modules uploaded for a realm's components.
pub const EXTENSION_MODULES: &str = "extension-modules";
