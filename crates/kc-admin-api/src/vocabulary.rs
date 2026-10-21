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
}

/// Path parameters read by name; the others are fields of the path structs capturing them.
pub mod param {
    pub const REALM: &str = "realm";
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
}

/// JSON members named in field errors.
pub mod field {
    pub const NAME: &str = "name";
    pub const CLIENT_ID: &str = "client_id";
    pub const OIDC: &str = "oidc";
    pub const GRANT_TYPES: &str = "grant_types";
    pub const AUTHENTICATION: &str = "authentication";
    pub const JWKS: &str = "jwks";
    pub const USERNAME: &str = "username";
    pub const EMAIL: &str = "email";
    pub const FIRST_NAME: &str = "first_name";
    pub const LAST_NAME: &str = "last_name";
    pub const ATTRIBUTES: &str = "attributes";
    pub const EMAIL_VERIFIED: &str = "email_verified";
    pub const REQUIRED_ACTIONS: &str = "required_actions";
    pub const PARENT_ID: &str = "parent_id";
    pub const PASSWORD: &str = "password";
    pub const PATTERN: &str = "pattern";
    pub const MAX_LENGTH: &str = "max_length";
    pub const MAX: &str = "max";
    pub const GRACE_PERIOD: &str = "grace_period_seconds";
    pub const IDLE: &str = "idle_seconds";
    pub const MAX_LIFESPAN: &str = "max_lifespan_seconds";
    pub const SSO: &str = "sso";
    pub const REMEMBER_ME: &str = "remember_me";
    pub const OFFLINE: &str = "offline";
    pub const CLIENT: &str = "client";
    pub const CLIENT_OFFLINE: &str = "client_offline";
    pub const ACCESS_TOKEN_LIFESPAN: &str = "access_token_lifespan_seconds";
    pub const AUTHORIZATION_CODE_LIFESPAN: &str = "authorization_code_lifespan_seconds";
    pub const LOGIN_TIMEOUT: &str = "login_timeout_seconds";
    pub const USER_ACTION_TIMEOUT: &str = "user_action_timeout_seconds";
    pub const ACTION_TOKENS: &str = "action_tokens";
    pub const ADMIN_ISSUED: &str = "admin_issued_seconds";
    pub const USER_ISSUED: &str = "user_issued_seconds";
    pub const PER_ACTION: &str = "per_action_seconds";
    pub const EXPIRE_AFTER: &str = "expire_after_seconds";
    pub const DIGITS: &str = "digits";
    pub const KIND: &str = "kind";
    pub const PERIOD: &str = "period_seconds";
    pub const LOGIN_EVENTS: &str = "login_events";
    pub const ADMIN_EVENTS: &str = "admin_events";
    pub const EXPIRATION: &str = "expiration_seconds";
}

pub mod separator {
    pub const PATH: &str = "/";
    /// Between a JSON member and its parent in field paths, e.g. `oidc.grant_types`.
    pub const FIELD: &str = ".";
}

pub mod limit {
    use std::time::Duration;

    use kc_model::duration::days;

    pub const DEFAULT_PAGE_SIZE: u32 = 100;
    pub const MAX_PAGE_SIZE: u32 = 1_000;
    /// Longest time a rotated client secret stays valid.
    pub const MAX_SECRET_GRACE: Duration = days(30);
}

pub mod media_type {
    pub const JSON: &str = "application/json";
    /// RFC 9457.
    pub const PROBLEM_JSON: &str = "application/problem+json";
    /// Before the parameters of a media type, e.g. `; charset=utf-8`.
    pub const PARAMETERS: char = ';';
}

/// Usernames of client service accounts: the prefix followed by the lower-cased `client_id`.
pub const SERVICE_ACCOUNT_PREFIX: &str = "service-account-";
