//! What seeded tenants hold and the requests name.

/// The realm of every seeded tenant.
pub const REALM: &str = "main";
pub const TENANT_PREFIX: &str = "bench-";
pub const USER_PREFIX: &str = "user-";
pub const PASSWORD: &str = "bench-password-of-the-load-tests";

/// A confidential client using client credentials, acting as resource server.
pub const SERVICE: &str = "bench-service";
pub const SERVICE_SECRET: &str = "bench-service-secret-of-the-load-tests";
/// A public client signing users in through the headless API.
pub const APP: &str = "bench-app";
/// A confidential client whose service account searches users through the admin API.
pub const ADMIN: &str = "bench-admin";
pub const ADMIN_SECRET: &str = "bench-admin-secret-of-the-load-tests";
/// The client scope putting the admin API in a token's audience.
pub const ADMIN_API_SCOPE: &str = "admin-api";
pub const REDIRECT_URI: &str = "http://localhost/callback";
/// The resource of the service's resource server.
pub const RESOURCE: &str = "reports";

/// Paths below a tenant's realm.
pub mod path {
    pub const TOKEN: &str = "/protocol/openid-connect/token";
    pub const INTROSPECT: &str = "/protocol/openid-connect/token/introspect";
    pub const HEADLESS_START: &str = "/protocol/openid-connect/headless/start";
    pub const HEADLESS_CONTINUE: &str = "/protocol/openid-connect/headless/continue";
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
    pub const RESPONSE_MODE: &str = "response_mode";
    pub const CLIENT_CREDENTIALS: &str = "client_credentials";
    pub const AUTHORIZATION_CODE: &str = "authorization_code";
    pub const UMA_TICKET: &str = "urn:ietf:params:oauth:grant-type:uma-ticket";
    pub const DECISION: &str = "decision";
    pub const ACCESS_TOKEN: &str = "access_token";
}
