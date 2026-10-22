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
}

/// Members of native clients.
pub(crate) mod client {
    pub(crate) const ID: &str = "id";
    pub(crate) const NAME: &str = "name";
    pub(crate) const DESCRIPTION: &str = "description";
    pub(crate) const ENABLED: &str = "enabled";
    pub(crate) const AUTHENTICATION: &str = "authentication";
    pub(crate) const METHOD: &str = "method";
    pub(crate) const PUBLIC: &str = "none";
    pub(crate) const CLIENT_SECRET: &str = "client_secret";
    pub(crate) const SECRET: &str = "secret";
    pub(crate) const CONSENT_REQUIRED: &str = "consentRequired";
    pub(crate) const FULL_SCOPE_ALLOWED: &str = "fullScopeAllowed";
    pub(crate) const ROOT_URL: &str = "rootUrl";
    pub(crate) const HOME_URL: &str = "homeUrl";
    pub(crate) const CLIENT_SCOPES: &str = "clientScopes";
    pub(crate) const DEFAULT: &str = "default";
    pub(crate) const OPTIONAL: &str = "optional";
    pub(crate) const OIDC: &str = "oidc";
    pub(crate) const GRANT_TYPES: &str = "grantTypes";
    pub(crate) const REDIRECT_URIS: &str = "redirectUris";
    pub(crate) const WEB_ORIGINS: &str = "webOrigins";
    pub(crate) const ACCESS_TOKEN_LIFESPAN: &str = "accessTokenLifespanSeconds";
    pub(crate) const POST_LOGOUT_REDIRECTS: &str = "postLogoutRedirects";
    pub(crate) const POST_LOGOUT_REDIRECT_URIS: &str = "postLogoutRedirectUris";
    pub(crate) const ALSO_REDIRECT_URIS: &str = "also_redirect_uris";
    pub(crate) const LISTED: &str = "listed";
    /// Keycloak's `protocol` of every client here.
    pub(crate) const OPENID_CONNECT: &str = "openid-connect";
}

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

/// Keycloak's client attributes.
pub(crate) mod attribute {
    pub(crate) const ACCESS_TOKEN_LIFESPAN: &str = "access.token.lifespan";
    pub(crate) const DEVICE_GRANT: &str = "oauth2.device.authorization.grant.enabled";
    pub(crate) const TOKEN_EXCHANGE: &str = "standard.token.exchange.enabled";
    pub(crate) const POST_LOGOUT_REDIRECT_URIS: &str = "post.logout.redirect.uris";
    /// In `post.logout.redirect.uris`: the redirect URIs count too.
    pub(crate) const SAME_AS_REDIRECT_URIS: &str = "+";
    pub(crate) const LIST_SEPARATOR: &str = "##";
    pub(crate) const TRUE: &str = "true";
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
pub(crate) const QUERY_START: &str = "?";

/// Rows Keycloak returns when a user query names no `max`.
pub(crate) const DEFAULT_MAX_RESULTS: u32 = 100;

/// Rows the native API returns per page; Keycloak clients ask for everything at once.
pub(crate) const NATIVE_PAGE_SIZE: u32 = 1_000;

/// Upper bound of a native response body.
pub(crate) const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
