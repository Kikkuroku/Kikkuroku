//! Paths, names and texts of the account API.

/// Path segments and captures.
pub mod path {
    /// The realms the API is served for: `/realms/{realm}/account/v1`.
    pub const BASE: &str = "/realms/{realm}/account/v1";
    pub const REALM: &str = "{realm}";
    pub const CREDENTIALS: &str = "credentials";
    pub const CREDENTIAL: &str = "{credential}";
    pub const LABEL: &str = "label";
    pub const SESSIONS: &str = "sessions";
    pub const SESSION: &str = "{session}";
    pub const APPLICATIONS: &str = "applications";
    /// An application by its client id.
    pub const APPLICATION: &str = "{client}";
    pub const CONSENT: &str = "consent";
    pub const SEPARATOR: &str = "/";
}

/// Path parameters read by name.
pub mod param {
    pub const REALM: &str = "realm";
}

/// OpenAPI tags grouping the operations.
pub mod tag {
    pub const PROFILE: &str = "profile";
    pub const CREDENTIALS: &str = "credentials";
    pub const SESSIONS: &str = "sessions";
    pub const APPLICATIONS: &str = "applications";
}

/// What the account API's OpenAPI document says of itself and its operations.
pub mod openapi {
    pub const TITLE: &str = "keycloak-rs account API";
    pub const API_VERSION: &str = "v1";
    /// The `account` roles any one of which allows an operation.
    pub const REQUIRED_ROLES: &str = "x-required-roles";
    /// Present on sensitive operations: they answer `insufficient_user_authentication` unless
    /// the user authenticated recently and strongly enough (RFC 9470).
    pub const STEP_UP: &str = "x-step-up";
}

pub mod media_type {
    /// RFC 9457.
    pub const PROBLEM_JSON: &str = "application/problem+json";
}

/// CORS (Fetch standard): browsers call the API from the origins of the token's client.
pub mod cors {
    pub const ALLOWED_METHODS: &str = "GET, PUT, POST, DELETE";
    pub const ALLOWED_HEADERS: &str = "Authorization, Content-Type";
    /// How long browsers may keep a preflight answer, in seconds.
    pub const MAX_AGE: &str = "3600";
}

/// Members of request bodies, for the paths of field errors.
pub mod field {
    pub const ATTRIBUTES: &str = "attributes";
    pub const LABEL: &str = "label";
}

/// Details of the events the API records.
pub mod event_detail {
    /// The profile attributes an update changed, separated by
    /// [`EVENT_DETAIL_LIST_SEPARATOR`](super::EVENT_DETAIL_LIST_SEPARATOR).
    pub const UPDATED_ATTRIBUTES: &str = "updated_attributes";
    pub const USERNAME: &str = "username";
    /// The client whose access the user revoked.
    pub const REVOKED_CLIENT: &str = "revoked_client";
    pub use kc_authn::vocabulary::event_detail::{
        CREDENTIAL_ID, CREDENTIAL_LABEL, CREDENTIAL_TYPE,
    };
}

/// Message keys and English templates of the account API's own violations.
pub mod violation {
    pub mod key {
        pub const MISSING_CREDENTIAL_LABEL: &str = "missingCredentialLabel";
        pub const CREDENTIAL_LABEL_TOO_LONG: &str = "credentialLabelTooLongMessage";
    }

    pub mod template {
        pub const MISSING_CREDENTIAL_LABEL: &str = "a label is required";
        pub const CREDENTIAL_LABEL_TOO_LONG: &str = "the label must be at most {0} characters long";
    }
}

/// Between the values of a list in an event detail.
pub const EVENT_DETAIL_LIST_SEPARATOR: &str = ",";
