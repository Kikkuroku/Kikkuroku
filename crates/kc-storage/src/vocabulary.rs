//! Names shared by the storage backends.

/// Fields named in `Duplicate` errors.
pub mod field {
    pub const ID: &str = "id";
    pub const NAME: &str = "name";
    pub const ALIAS: &str = "alias";
    pub const CLIENT_ID: &str = "client_id";
    pub const CLIENT: &str = "client";
    pub const DOMAIN: &str = "domain";
    pub const EMAIL: &str = "email";
    pub const USERNAME: &str = "username";
    pub const WEBAUTHN_ID: &str = "webauthn_id";
    pub const SERVICE_ACCOUNT_CLIENT: &str = "service account client";
    pub const FEDERATION_LINK: &str = "federation link";
    pub const KID: &str = "kid";
    pub const SUBJECT: &str = "subject";
    pub const IDENTITY_PROVIDER: &str = "identity provider";
}

pub mod separator {
    /// Between the parts of a composite id in errors, e.g. `<user id>/<client id>`.
    pub const COMPOSITE_ID: &str = "/";
    /// Between the segments of admin events' resource paths.
    pub const RESOURCE_PATH: char = '/';
}

/// Names of the keys transactions guard.
pub mod guard {
    pub const QUOTA: &str = "quota:";
    pub const USER_SESSIONS: &str = "sessions:";
    pub const LOGIN_ATTEMPTS: &str = "login-attempts:";
    pub const GROUP_TREE: &str = "group-tree:";
    pub const COMPONENT_TREE: &str = "component-tree:";

    pub mod quota {
        pub const REALMS: &str = "realms";
        pub const CLIENTS: &str = "clients";
        pub const USERS: &str = "users";
        pub const EXTENSIONS: &str = "extensions";
        pub const EXTENSION_MODULE_BYTES: &str = "extension-module-bytes";
    }
}
