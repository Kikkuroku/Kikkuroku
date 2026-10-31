//! What seeded tenants hold and the requests name.

/// The realm of every seeded keycloak-rs tenant.
pub const REALM: &str = "main";
pub const TENANT_PREFIX: &str = "bench-";
pub const USER_PREFIX: &str = "user-";
pub const PASSWORD: &str = "bench-password-of-the-load-tests";

/// A confidential client using client credentials, acting as resource server.
pub const SERVICE: &str = "bench-service";
pub const SERVICE_SECRET: &str = "bench-service-secret-of-the-load-tests";
/// A public client users sign in to.
pub const APP: &str = "bench-app";
/// A confidential client whose service account searches users through the admin API.
pub const ADMIN: &str = "bench-admin";
pub const ADMIN_SECRET: &str = "bench-admin-secret-of-the-load-tests";
/// The client scope putting the admin API in a token's audience.
pub const ADMIN_API_SCOPE: &str = "admin-api";
pub const REDIRECT_URI: &str = "http://localhost/callback";
/// The resource of the service's resource server, and its scope.
pub const RESOURCE: &str = "reports";
pub const VIEW: &str = "view";

/// Paths below a tenant's realm.
pub mod path {
    pub const TOKEN: &str = "/protocol/openid-connect/token";
    pub const INTROSPECT: &str = "/protocol/openid-connect/token/introspect";
    pub const HEADLESS_START: &str = "/protocol/openid-connect/headless/start";
    pub const HEADLESS_CONTINUE: &str = "/protocol/openid-connect/headless/continue";
    pub const AUTHORIZATION: &str = "/protocol/openid-connect/auth";
}

/// Request names, which the metrics group by.
pub mod request {
    pub const CLIENT_CREDENTIALS: &str = "token: client credentials";
    pub const INTROSPECTION: &str = "introspection";
    pub const LOGIN_START: &str = "login: start";
    pub const LOGIN_CREDENTIALS: &str = "login: credentials";
    pub const CODE_EXCHANGE: &str = "token: authorization code";
    pub const REFRESH: &str = "token: refresh";
    pub const ADMIN_SEARCH: &str = "admin: user search";
    pub const UMA_DECISION: &str = "token: uma-ticket decision";
}

/// OAuth parameters and values.
pub mod param {
    pub const GRANT_TYPE: &str = "grant_type";
    pub const CLIENT_ID: &str = "client_id";
    pub const CLIENT_SECRET: &str = "client_secret";
    pub const CODE: &str = "code";
    pub const REDIRECT_URI: &str = "redirect_uri";
    pub const CODE_VERIFIER: &str = "code_verifier";
    pub const REFRESH_TOKEN: &str = "refresh_token";
    pub const TOKEN: &str = "token";
    pub const PERMISSION: &str = "permission";
    pub const AUDIENCE: &str = "audience";
    pub const RESPONSE_MODE: &str = "response_mode";
    pub const CLIENT_CREDENTIALS: &str = "client_credentials";
    pub const AUTHORIZATION_CODE: &str = "authorization_code";
    pub const UMA_TICKET: &str = "urn:ietf:params:oauth:grant-type:uma-ticket";
    pub const DECISION: &str = "decision";
    pub const ACCESS_TOKEN: &str = "access_token";
    pub const RESPONSE_TYPE: &str = "response_type";
    pub const SCOPE: &str = "scope";
    pub const OPENID: &str = "openid";
    pub const CODE_CHALLENGE: &str = "code_challenge";
    pub const CODE_CHALLENGE_METHOD: &str = "code_challenge_method";
    pub const S256: &str = "S256";
}

/// Keycloak's browser login: its form, the cookies of the login session and the redirect.
pub mod keycloak {
    pub const LOGIN_FORM: &str = "id=\"kc-form-login\"";
    pub const FORM_ACTION: &str = "action=\"";
    pub const QUOTE: char = '"';
    pub const ESCAPED_AMPERSAND: &str = "&amp;";
    pub const AMPERSAND: &str = "&";
    pub const USERNAME_FIELD: &str = "username";
    pub const PASSWORD_FIELD: &str = "password";
    pub const CREDENTIAL_ID: &str = "credentialId";
    pub const ATTRIBUTE_SEPARATOR: char = ';';
    pub const COOKIE_SEPARATOR: &str = "; ";
    pub const QUERY: char = '?';
    /// The status of the redirect back to the client after a successful login.
    pub const REDIRECTED: u16 = 302;
    /// The suffix of the realm files Keycloak's directory import reads.
    pub const REALM_FILE: &str = "-realm.json";
    /// Turns Keycloak's prefix search into an infix one.
    pub const WILDCARD: char = '*';
}
