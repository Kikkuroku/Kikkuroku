//! Paths, notes, limits and separators of identity brokering.

/// Paths relative to a realm's issuer URL.
pub mod path {
    /// Followed by the provider alias.
    pub const BROKER: &str = "/broker";
    /// After the alias: where providers send the browser back to.
    pub const ENDPOINT: &str = "/endpoint";
    /// After the alias: where the login page's button for the provider leads.
    pub const LOGIN: &str = "/login";
    pub const SEPARATOR: &str = "/";
}

/// Authentication session notes, each holding a JSON record.
pub mod note {
    /// The login sent to a provider, until the browser comes back.
    pub const PENDING_LOGIN: &str = "broker-login";
    /// The first broker login of an identity no account is linked to yet.
    pub const FIRST_LOGIN: &str = "broker-first-login";
    /// The provider session the user session will come from.
    pub const BROKER_SESSION: &str = "broker-session";
}

/// OpenID Connect Discovery 1.0.
pub mod discovery {
    /// Appended to the issuer, without its trailing slash.
    pub const WELL_KNOWN: &str = "/.well-known/openid-configuration";
    /// Discovery documents kept per issuer.
    pub const CACHE_ENTRIES: u64 = 1_000;
    pub const CACHE_TTL_SECS: u64 = 600;
}

/// Between the authentication session id and the secret in `state`.
pub const STATE_SEPARATOR: char = '.';

/// Random bytes of the `state` secret, the `nonce` and the PKCE code verifier.
pub const STATE_BYTES: usize = 32;
pub const NONCE_BYTES: usize = 32;
pub const CODE_VERIFIER_BYTES: usize = 32;

/// Client assertions sent to providers' token endpoints.
pub mod assertion {
    pub const JWT_ID_BYTES: usize = 16;
    pub const LIFESPAN_SECS: i64 = 60;
}

/// `use` of JWKs that only encrypt; they never verify ID tokens.
pub const KEY_USE_ENCRYPTION: &str = "enc";

/// HTTP status codes counted as success.
pub const SUCCESS_STATUSES: std::ops::RangeInclusive<u16> = 200..=299;
/// Lowest status of server errors.
pub const SERVER_ERROR_STATUS: u16 = 500;

/// Name the id of the account a first broker login creates is derived under from its
/// authentication session.
pub(crate) const BROKERED_USER: &str = "brokered-user";

/// Pages of first broker logins.
pub mod first_login {
    /// Form fields.
    pub mod field {
        /// [`LINK_ACCOUNT`] links the identity to the existing account; [`REVIEW_PROFILE`]
        /// goes back to reviewing the profile.
        pub const SUBMIT_ACTION: &str = "submitAction";
        pub const LINK_ACCOUNT: &str = "linkAccount";
        pub const REVIEW_PROFILE: &str = "updateProfile";
    }
}
