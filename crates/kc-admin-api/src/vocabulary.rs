//! Paths, parameters, JSON field names, limits and media types of the admin API.

/// Route segments.
pub mod segment {
    pub const ADMIN: &str = "admin";
    pub const VERSION: &str = "v1";
    pub const REALMS: &str = "realms";
    pub const SETTINGS: &str = "settings";
    pub const CLIENTS: &str = "clients";
    pub const SECRET: &str = "secret";
    pub const CLIENT_SCOPES: &str = "client-scopes";
    pub const PROTOCOL_MAPPERS: &str = "protocol-mappers";
    pub const SCOPE_MAPPINGS: &str = "scope-mappings";
    pub const REALM_IMPORTS: &str = "realm-imports";
    pub const TENANTS: &str = "tenants";
    pub const CLIENT_INITIAL_ACCESS: &str = "client-initial-access";
    pub const QUERY: &str = "query";
    pub const IMPORTS: &str = "imports";
    pub const DOCUMENT: &str = "document";
    pub const ROLES: &str = "roles";
    pub const COMPOSITES: &str = "composites";
    pub const GROUPS: &str = "groups";
    pub const CHILDREN: &str = "children";
    pub const MEMBERS: &str = "members";
    pub const ROLE_MAPPINGS: &str = "role-mappings";
    pub const EFFECTIVE: &str = "effective";
    pub const USERS: &str = "users";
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
    pub const PROFILE: &str = "profile";
    pub const SERVICE_ACCOUNT_USER: &str = "service-account-user";
    pub const GROUP_BY_PATH: &str = "group-by-path";
    pub const ADMIN_EVENTS: &str = "admin-events";
    pub const VALIDATE: &str = "validate";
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
}

/// Path parameters read by name; the others are fields of the path structs capturing them.
pub mod param {
    pub const REALM: &str = "realm";
    pub const ORGANIZATION: &str = "organization";
}

/// Route captures.
pub mod capture {
    pub const REALM: &str = "{realm}";
    pub const CLIENT: &str = "{client}";
    pub const SCOPE: &str = "{scope}";
    pub const ROLE: &str = "{role}";
    pub const COMPOSITE: &str = "{composite}";
    pub const GROUP: &str = "{group}";
    pub const USER: &str = "{user}";
    pub const CREDENTIAL: &str = "{credential}";
    pub const MAPPER: &str = "{mapper}";
    pub const SESSION: &str = "{session}";
    pub const KEY: &str = "{key}";
    pub const FLOW: &str = "{flow}";
    pub const ACTION: &str = "{action}";
    pub const ORGANIZATION: &str = "{organization}";
    pub const INVITATION: &str = "{invitation}";
    pub const ACCESS: &str = "{access}";
    /// A tenant managed by operators; `{tenant}` addresses the request's own tenant.
    pub const MANAGED_TENANT: &str = "{managedTenant}";
    /// The rest of the path, slashes included.
    pub const PATH: &str = "{*path}";
    pub const OPEN: &str = "{";
    /// Opens a capture of the rest of the path.
    pub const REST_OPEN: &str = "{*";
    pub const CLOSE: &str = "}";
}

/// Message keys of field errors that are not policy violations.
pub mod message {
    pub const MISSING_PASSWORD: &str = "missingPasswordMessage";
    pub const UNSUPPORTED_PASSWORD_HASH: &str = "unsupportedPasswordHashMessage";
    pub const MISSING_CREDENTIAL_LABEL: &str = "missingCredentialLabel";
    pub const CREDENTIAL_LABEL_TOO_LONG: &str = "credentialLabelTooLongMessage";
}

/// JSON members named in field errors.
pub mod field {
    pub const NAME: &str = "name";
    pub const CLIENT_SCOPES: &str = "clientScopes";
    pub const GROUPS: &str = "groups";
    /// The first administrator of a new tenant.
    pub const ADMIN: &str = "admin";
    pub const CURSOR: &str = "cursor";
    pub const ROLE: &str = "role";
    pub const GROUP: &str = "group";
    pub const ORGANIZATION: &str = "organization";
    pub const FEDERATION: &str = "federation";
    pub const EXPIRES_IN_SECONDS: &str = "expiresInSeconds";
    pub const CLIENT_ID: &str = "clientId";
    pub const OIDC: &str = "oidc";
    pub const GRANT_TYPES: &str = "grantTypes";
    pub const AUTHENTICATION: &str = "authentication";
    pub const JWKS: &str = "jwks";
    pub const USERNAME: &str = "username";
    pub const EMAIL: &str = "email";
    pub const FIRST_NAME: &str = "firstName";
    pub const LAST_NAME: &str = "lastName";
    pub const ATTRIBUTES: &str = "attributes";
    /// The group of a user profile attribute.
    pub const ATTRIBUTE_GROUP: &str = "group";
    pub const VALIDATIONS: &str = "validations";
    pub const EMAIL_VERIFIED: &str = "emailVerified";
    pub const REQUIRED_ACTIONS: &str = "requiredActions";
    pub const PARENT_ID: &str = "parentId";
    pub const PASSWORD: &str = "password";
    pub const HASH: &str = "hash";
    pub const LABEL: &str = "label";
    pub const PATTERN: &str = "pattern";
    pub const MAX_LENGTH: &str = "maxLength";
    pub const MAX: &str = "max";
    pub const GRACE_PERIOD: &str = "gracePeriodSeconds";
    pub const IDLE: &str = "idleSeconds";
    pub const MAX_LIFESPAN: &str = "maxLifespanSeconds";
    pub const SSO: &str = "sso";
    pub const REMEMBER_ME: &str = "rememberMe";
    pub const OFFLINE: &str = "offline";
    pub const CLIENT: &str = "client";
    pub const CLIENT_OFFLINE: &str = "clientOffline";
    pub const ACCESS_TOKEN_LIFESPAN: &str = "accessTokenLifespanSeconds";
    pub const AUTHORIZATION_CODE_LIFESPAN: &str = "authorizationCodeLifespanSeconds";
    pub const LOGIN_TIMEOUT: &str = "loginTimeoutSeconds";
    pub const USER_ACTION_TIMEOUT: &str = "userActionTimeoutSeconds";
    pub const ACTION_TOKENS: &str = "actionTokens";
    pub const ADMIN_ISSUED: &str = "adminIssuedSeconds";
    pub const USER_ISSUED: &str = "userIssuedSeconds";
    pub const PER_ACTION: &str = "perActionSeconds";
    pub const EXPIRE_AFTER: &str = "expireAfterSeconds";
    pub const DIGITS: &str = "digits";
    pub const KIND: &str = "kind";
    pub const PERIOD: &str = "periodSeconds";
    pub const LOGIN_EVENTS: &str = "loginEvents";
    pub const ADMIN_EVENTS: &str = "adminEvents";
    pub const EXPIRATION: &str = "expirationSeconds";
    pub const STEPS: &str = "steps";
    pub const PROVIDER: &str = "provider";
    pub const FORM: &str = "form";
    pub const BROWSER: &str = "browser";
    pub const REGISTRATION: &str = "registration";
    pub const RESET_CREDENTIALS: &str = "resetCredentials";
    pub const CLIENT_AUTHENTICATION: &str = "clientAuthentication";
    pub const FIRST_BROKER_LOGIN: &str = "firstBrokerLogin";
    pub const DEFAULT_ACTION: &str = "defaultAction";
    pub const MAPPING_ROLE: &str = "mapping.role";
    pub const MAPPING_CLIENT: &str = "mapping.client";
    pub const MAPPING_NOTE: &str = "mapping.note";
    pub const MAPPING_AUDIENCE: &str = "mapping.audience";
    pub const ALIAS: &str = "alias";
    pub const DOMAINS: &str = "domains";
    pub const IDENTITY_PROVIDERS: &str = "identityProviders";
    pub const IDENTITY_PROVIDER: &str = "identityProvider";
    pub const AUTO_REDIRECT: &str = "autoRedirect";
    pub const REDIRECT_URI: &str = "redirectUri";
}

/// Members and values of the OpenAPI document.
pub mod openapi {
    pub const VERSION: &str = "3.1.0";
    pub const TITLE: &str = "keycloak-rs admin API";
    pub const API_VERSION: &str = "v1";
    /// Where the generator puts the schemas the operations refer to.
    pub const DEFINITIONS: &str = "/components/schemas";
    pub const BEARER: &str = "bearer";
    pub const HTTP: &str = "http";
    pub const JWT: &str = "JWT";
    /// The response every operation may answer with a problem.
    pub const CLIENT_ERRORS: &str = "4XX";
    pub const PROBLEM_DESCRIPTION: &str = "An RFC 9457 problem";
    pub const TYPE: &str = "type";
    pub const STRING: &str = "string";
    pub const FORMAT: &str = "format";
    pub const UUID: &str = "uuid";
    pub const REQUIRED: &str = "required";
    pub const PROPERTIES: &str = "properties";
    /// Replaced by the document's URL in the Swagger UI page.
    pub const DOCUMENT_URL_MARKER: &str = "__DOCUMENT_URL__";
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
}

/// Members of realm documents named in field errors.
pub mod document {
    pub const REALM: &str = "realm";
    pub const CLIENT_SCOPES: &str = "clientScopes";
    pub const ROLES: &str = "roles";
    pub const CLIENTS: &str = "clients";
    pub const GROUPS: &str = "groups";
    pub const USERS: &str = "users";
    pub const SUB_GROUPS: &str = "subGroups";
    pub const NAME: &str = "name";
    pub const CLIENT_ID: &str = "clientId";
    pub const USERNAME: &str = "username";
    pub const PROTOCOL_MAPPERS: &str = "protocolMappers";
    pub const SCOPE_MAPPINGS: &str = "scopeMappings";
    pub const COMPOSITES: &str = "composites";
    pub const SERVICE_ACCOUNT_ROLES: &str = "serviceAccountRoles";
    pub const PASSWORD: &str = "password";
    pub const HASH: &str = "hash";
    pub const VALUE: &str = "value";
    pub const AUTHENTICATION: &str = "authentication";
    pub const SECRET: &str = "secret";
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
}

pub mod separator {
    pub const PATH: &str = "/";
    /// Between a JSON member and its parent in field paths, e.g. `oidc.grant_types`.
    pub const FIELD: &str = ".";
    /// Around the index of a list element in field paths, e.g. `attributes[2].name`.
    pub const INDEX_OPEN: char = '[';
    pub const INDEX_CLOSE: char = ']';
    /// Between an attribute's name and value in the `q` filter of user listings.
    pub const ATTRIBUTE: char = ':';
}

pub mod limit {
    use std::time::Duration;

    use kc_model::duration::days;

    pub const DEFAULT_PAGE_SIZE: u32 = 100;
    pub const MAX_PAGE_SIZE: u32 = 1_000;
    pub const DEFAULT_QUERY_PAGE_SIZE: u32 = 20;
    pub const MAX_QUERY_PAGE_SIZE: u32 = 100;
    /// How far a user query's role and group criteria may expand.
    pub const QUERY_BREADTH: kc_core::Breadth = kc_core::Breadth {
        roles: 1_000,
        groups: 1_000,
    };
    /// Attribute pairs in one user search.
    pub const MAX_ATTRIBUTE_FILTERS: usize = 16;
    /// Longest time a rotated client secret stays valid.
    pub const MAX_SECRET_GRACE: Duration = days(30);
    pub const MAX_CREDENTIAL_LABEL_CHARS: usize = 255;
}

pub mod media_type {
    pub const JSON: &str = "application/json";
    /// RFC 9457.
    pub const PROBLEM_JSON: &str = "application/problem+json";
    /// Before the parameters of a media type, e.g. `; charset=utf-8`.
    pub const PARAMETERS: char = ';';
}
