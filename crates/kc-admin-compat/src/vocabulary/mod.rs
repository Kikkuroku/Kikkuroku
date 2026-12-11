//! Keycloak's admin paths and parameters, and the native ones they map to.

/// Path segments.
pub(crate) mod segment {
    pub(crate) const ADMIN: &str = "admin";
    pub(crate) const REALMS: &str = "realms";
    /// The native API's version segment, between `admin` and `realms`.
    pub(crate) const NATIVE_VERSION: &str = "v1";
    pub(crate) const USERS: &str = "users";
    pub(crate) const COUNT: &str = "count";
    pub(crate) const RESET_PASSWORD: &str = "reset-password";
    pub(crate) const PASSWORD: &str = "password";
    /// The native import of a hashed password.
    pub(crate) const PASSWORD_HASH: &str = "password-hash";
    pub(crate) const CREDENTIALS: &str = "credentials";
    pub(crate) const GROUPS: &str = "groups";
    pub(crate) const GROUP_BY_PATH: &str = "group-by-path";
    pub(crate) const CHILDREN: &str = "children";
    pub(crate) const MEMBERS: &str = "members";
    pub(crate) const ROLES: &str = "roles";
    pub(crate) const CLIENTS: &str = "clients";
    pub(crate) const COMPOSITES: &str = "composites";
    pub(crate) const REALM: &str = "realm";
    pub(crate) const ROLE_MAPPINGS: &str = "role-mappings";
    /// Keycloak's effective role mappings.
    pub(crate) const COMPOSITE: &str = "composite";
    /// The native effective role mappings.
    pub(crate) const EFFECTIVE: &str = "effective";
    pub(crate) const CLIENT_SECRET: &str = "client-secret";
    /// The native secret rotation.
    pub(crate) const NATIVE_SECRET: &str = "secret";
    pub(crate) const SERVICE_ACCOUNT_USER: &str = "service-account-user";
    pub(crate) const CLIENT_SCOPES: &str = "client-scopes";
    pub(crate) const ADMIN_EVENTS: &str = "admin-events";
    pub(crate) const PROFILE: &str = "profile";
    pub(crate) const SETTINGS: &str = "settings";
    pub(crate) const USER_PROFILE: &str = "user-profile";
    /// The native import of a realm document.
    pub(crate) const REALM_IMPORTS: &str = "realm-imports";
    /// The password policy: the extension's resource and the native settings group alike.
    pub(crate) const PASSWORD_POLICY: &str = "password-policy";
    pub(crate) const VALIDATE: &str = "validate";
}

pub(crate) mod profile;

pub(crate) mod client;

/// Members and filters of realms and admin events, native and Keycloak's.
pub(crate) mod event {
    pub(crate) const ID: &str = "id";
    pub(crate) const NAME: &str = "name";
    pub(crate) const DISPLAY_NAME: &str = "displayName";
    pub(crate) const ENABLED: &str = "enabled";
    pub(crate) const TIME: &str = "time";
    pub(crate) const OPERATION: &str = "operation";
    pub(crate) const RESOURCE: &str = "resource";
    pub(crate) const RESOURCE_PATH: &str = "resourcePath";
    pub(crate) const REPRESENTATION: &str = "representation";
    pub(crate) const ERROR: &str = "error";
    pub(crate) const ACTOR: &str = "actor";
    pub(crate) const REALM_ID: &str = "realmId";
    pub(crate) const USER_ID: &str = "userId";
    pub(crate) const IP_ADDRESS: &str = "ipAddress";
    pub(crate) const FROM: &str = "from";
    pub(crate) const TO: &str = "to";
    pub(crate) const OPERATION_TYPES: &str = "operationTypes";
    pub(crate) const RESOURCE_TYPES: &str = "resourceTypes";
    pub(crate) const AUTH_USER: &str = "authUser";
    pub(crate) const DATE_FROM: &str = "dateFrom";
    pub(crate) const DATE_TO: &str = "dateTo";
    pub(crate) const DATE_FORMAT: &str = "%Y-%m-%d";
}

pub(crate) mod attribute;
/// Keycloak's protocol mappers.
pub(crate) mod mapper;

pub(crate) mod realm_setting;

/// Keycloak's realm export, as far as an import reads it.
pub(crate) mod import {
    /// Clients of every Keycloak realm that have no counterpart here: they, their roles and
    /// references to them are left out.
    pub(crate) const KEYCLOAK_ONLY_CLIENTS: [&str; 4] = [
        "account",
        "account-console",
        "broker",
        "security-admin-console",
    ];
    /// `sslRequired` for every request.
    pub(crate) const TLS_ALL: &str = "all";
    /// Client scope attributes.
    pub(crate) const INCLUDE_IN_TOKEN_SCOPE: &str = "include.in.token.scope";
    pub(crate) const DISPLAY_ON_CONSENT_SCREEN: &str = "display.on.consent.screen";
    pub(crate) const CONSENT_SCREEN_TEXT: &str = "consent.screen.text";
    /// What a parameterized scope's argument names.
    pub(crate) const PARAMETERIZED_SCOPE_TYPE: &str = "parameterized.scope.type";
    pub(crate) const USER_DELEGATION_TYPE: &str = "user-delegation";
    pub(crate) const CLIENT_DELEGATION_TYPE: &str = "client-delegation";
    /// The native import's strategy for entities the new realm holds already (the blueprint's).
    pub(crate) const STRATEGY: &str = "strategy";
    pub(crate) const SKIP: &str = "skip";
}

/// Route captures.
pub(crate) mod capture {
    pub(crate) const REALM: &str = "{realm}";
    pub(crate) const USER: &str = "{user}";
    pub(crate) const GROUP: &str = "{group}";
    pub(crate) const CLIENT: &str = "{client}";
    pub(crate) const ROLE_NAME: &str = "{role}";
    /// A second client in the same path (composites of another client).
    pub(crate) const OTHER_CLIENT: &str = "{other}";
    /// The rest of the path, slashes included.
    pub(crate) const PATH: &str = "{*path}";
}

/// Query parameters.
pub(crate) mod param {
    pub(crate) const REALM: &str = "realm";
    pub(crate) const USER: &str = "user";
    pub(crate) const GROUP: &str = "group";
    pub(crate) const CLIENT: &str = "client";
    pub(crate) const ROLE_NAME: &str = "role";
    pub(crate) const OTHER_CLIENT: &str = "other";
    pub(crate) const PATH: &str = "path";
    pub(crate) const SEARCH: &str = "search";
    /// The OAuth `client_id` member of a native client.
    pub(crate) const CLIENT_ID: &str = "clientId";
    pub(crate) const FIRST: &str = "first";
    pub(crate) const MAX: &str = "max";
    pub(crate) const USERNAME: &str = "username";
    pub(crate) const EXACT: &str = "exact";
    /// Continues a native keyset listing.
    pub(crate) const CURSOR: &str = "cursor";
    /// Native filters with the same name and meaning in both APIs.
    pub(crate) const USER_FILTERS: [&str; 9] = [
        "search",
        "username",
        "email",
        "firstName",
        "lastName",
        "exact",
        "enabled",
        "emailVerified",
        "q",
    ];
}

/// Members of the native API's problem answers.
pub(crate) mod problem {
    pub(crate) const ERRORS: &str = "errors";
    pub(crate) const CODE: &str = "code";
    pub(crate) const MESSAGE: &str = "message";
    pub(crate) const DETAIL: &str = "detail";
}

/// Keycloak's credential types.
pub(crate) mod credential_type {
    use kc_model::CredentialKind;

    pub(crate) const PASSWORD: &str = "password";
    const OTP: &str = "otp";
    const WEBAUTHN: &str = "webauthn";
    const PASSKEY: &str = "webauthn-passwordless";
    const RECOVERY_CODES: &str = "recovery-authn-codes";
    const PASSWORD_HISTORY: &str = "password-history";

    /// Keycloak's type of a credential of `kind`.
    pub(crate) const fn of(kind: CredentialKind) -> &'static str {
        match kind {
            CredentialKind::Password => PASSWORD,
            CredentialKind::Otp => OTP,
            CredentialKind::WebAuthn => WEBAUTHN,
            CredentialKind::Passkey => PASSKEY,
            CredentialKind::RecoveryCodes => RECOVERY_CODES,
            CredentialKind::PasswordHistory => PASSWORD_HISTORY,
        }
    }
}

pub(crate) const SEPARATOR: &str = "/";

/// What is written as an escape in one segment of a URL path: everything that would end the
/// segment, begin a query or a fragment, read as an escape itself, or cannot stand in a URL.
pub(crate) const PATH_SEGMENT: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'\\')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// The segments a URL path reads as "here" and "one up" instead of as names.
pub(crate) const DOT_SEGMENTS: [&str; 2] = [".", ".."];
pub(crate) const QUERY_START: &str = "?";

/// Rows a listing answers when it names no `max`; Keycloak's default for user queries.
pub(crate) const DEFAULT_MAX_RESULTS: u32 = 100;

/// Rows the native API returns per page.
pub(crate) const NATIVE_PAGE_SIZE: u32 = 1_000;

/// Rows a listing answers at most, whatever `max` asks for: one native page.
pub(crate) const MAX_RESULTS: u32 = NATIVE_PAGE_SIZE;

/// The sign of a negative `max`, Keycloak's "everything".
pub(crate) const MINUS: char = '-';

/// Upper bound of a native response body.
pub(crate) const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
