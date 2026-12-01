//! Paths, notes, limits and separators of identity brokering.

/// Paths relative to a realm's issuer URL.
pub mod path {
    /// Followed by the provider alias.
    pub const BROKER: &str = "/broker";
    /// After the alias: where providers send the browser back to.
    pub const ENDPOINT: &str = "/endpoint";
    /// After the alias: where the login page's button for the provider leads.
    pub const LOGIN: &str = "/login";
    /// After the alias: where the provider sends the browser back to after logging it out.
    pub const LOGOUT_RESPONSE: &str = "/logout-response";
    /// After the alias: where the provider posts back-channel logout requests.
    pub const BACKCHANNEL_LOGOUT: &str = "/backchannel-logout";
    /// After the alias: where clients retrieve a user's stored tokens of the provider.
    pub const TOKEN: &str = "/token";
    pub const SEPARATOR: &str = "/";
}

/// Authentication session notes, each holding a JSON record.
pub mod note {
    /// The login sent to a provider, until the browser comes back.
    pub const PENDING_LOGIN: &str = "broker-login";
    /// The first broker login of an identity no account is linked to yet.
    pub const FIRST_LOGIN: &str = "broker-first-login";
    /// The provider's tokens during a first broker login, a secret note.
    pub const FIRST_LOGIN_TOKENS: &str = "broker-first-login-tokens";
    /// The provider whose post broker login flow the signed-in user goes through.
    pub const POST_LOGIN: &str = "broker-post-login";
    /// How linking an identity at the client's request (`idp-link`) ended: the provider's
    /// alias once linked, refused otherwise.
    pub const LINKED: &str = "broker-linked";
    pub const LINK_REFUSED: &str = "broker-link-refused";
    /// The provider session the user session will come from.
    pub const BROKER_SESSION: &str = "broker-session";
    /// When the user authenticated at the provider, as it says.
    pub const PROVIDER_AUTHENTICATED_AT: &str = "broker-authenticated-at";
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

/// How long after it was issued a logout token from a provider is accepted.
pub const LOGOUT_TOKEN_MAX_AGE_SECS: i64 = 300;

/// Namespace of the single-use entries remembering the logout requests SAML providers sent.
pub const SAML_LOGOUT_REQUEST: &str = "saml-logout-request";

/// A stored provider access token expiring within this many seconds is refreshed before it is
/// handed out.
pub const TOKEN_MIN_VALIDITY_SECS: i64 = 5;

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

/// Built-in presets: their names, parameters and what they configure.
pub mod preset {
    pub const GITHUB: &str = "github";
    pub const GITLAB: &str = "gitlab";
    pub const GOOGLE: &str = "google";
    pub const LINKEDIN: &str = "linkedin";
    pub const MICROSOFT: &str = "microsoft";
    pub const FACEBOOK: &str = "facebook";
    pub const APPLE: &str = "apple";

    pub mod github {
        pub const AUTHORIZATION: &str = "https://github.com/login/oauth/authorize";
        pub const TOKEN: &str = "https://github.com/login/oauth/access_token";
        pub const USER: &str = "https://api.github.com/user";
        pub const SCOPES: [&str; 2] = ["read:user", "user:email"];
        /// Members of the user endpoint's answer.
        pub const ID: &str = "id";
        pub const LOGIN: &str = "login";
        pub const EMAIL: &str = "email";
        pub const NAME: &str = "name";
    }

    pub const GITLAB_ISSUER: &str = "https://gitlab.com";
    pub const GOOGLE_ISSUER: &str = "https://accounts.google.com";
    pub const LINKEDIN_ISSUER: &str = "https://www.linkedin.com/oauth";

    /// Microsoft Entra ID through the Microsoft identity platform and Microsoft Graph.
    pub mod microsoft {
        /// The directory: a tenant id or domain, or `common`, `organizations`, `consumers`.
        pub const TENANT: &str = "tenant";
        pub const DEFAULT_TENANT: &str = "common";
        /// Characters of tenant ids and domains.
        pub const TENANT_CHARACTERS: &str = "letters, digits, '.' and '-'";
        pub const TENANT_PUNCTUATION: [char; 2] = ['.', '-'];
        /// Followed by the tenant.
        pub const LOGIN: &str = "https://login.microsoftonline.com/";
        /// After the tenant.
        pub const AUTHORIZATION_PATH: &str = "/oauth2/v2.0/authorize";
        pub const TOKEN_PATH: &str = "/oauth2/v2.0/token";
        pub const USER: &str = "https://graph.microsoft.com/v1.0/me";
        pub const SCOPES: [&str; 1] = ["User.Read"];
        /// Members of the user endpoint's answer.
        pub const ID: &str = "id";
        pub const USER_PRINCIPAL_NAME: &str = "userPrincipalName";
        pub const MAIL: &str = "mail";
        pub const DISPLAY_NAME: &str = "displayName";
        pub const GIVEN_NAME: &str = "givenName";
        pub const SURNAME: &str = "surname";
    }

    /// Sign in with Apple.
    pub mod apple {
        pub const ISSUER: &str = "https://appleid.apple.com";
        /// Names and e-mail addresses are only sent with `response_mode=form_post`.
        pub const SCOPES: [&str; 2] = ["name", "email"];
    }

    /// Facebook Login and the Graph API.
    pub mod facebook {
        /// The Graph API version, e.g. `v21.0`; without it the app's default version answers.
        pub const VERSION: &str = "version";
        pub const VERSION_FORMAT: &str = "v<major>.<minor>";
        pub const VERSION_PREFIX: char = 'v';
        pub const VERSION_SEPARATOR: char = '.';
        pub const DIALOG: &str = "https://www.facebook.com";
        pub const GRAPH: &str = "https://graph.facebook.com";
        /// Before the paths, when a version is given.
        pub const PATH_SEPARATOR: &str = "/";
        pub const AUTHORIZATION_PATH: &str = "/dialog/oauth";
        pub const TOKEN_PATH: &str = "/oauth/access_token";
        pub const USER_PATH: &str = "/me";
        /// The user endpoint answers only the fields asked for.
        pub const FIELDS: &str = "fields";
        pub const FIELD_SEPARATOR: &str = ",";
        pub const SCOPES: [&str; 2] = ["email", "public_profile"];
        /// Members of the user endpoint's answer, all of them asked for.
        pub const ID: &str = "id";
        pub const EMAIL: &str = "email";
        pub const NAME: &str = "name";
        pub const FIRST_NAME: &str = "first_name";
        pub const LAST_NAME: &str = "last_name";
        pub const USER_FIELDS: [&str; 5] = [ID, NAME, EMAIL, FIRST_NAME, LAST_NAME];
    }
}
