//! Notes and token types of browser logins.

/// Authentication session notes.
pub mod note {
    /// Set once the flow succeeded and required actions run.
    pub const ACTIONS_PHASE: &str = "actions-phase";
    /// Set when the user asked to be remembered.
    pub const REMEMBER_ME: &str = "remember-me";
    /// The user code of the device the login approves.
    pub const DEVICE_USER_CODE: &str = "device-user-code";
    /// Set once the consent page was shown.
    pub const CONSENT_PHASE: &str = "consent-phase";
    /// Set once the session showed the user a page.
    pub const INTERACTED: &str = "interacted";
    pub const SET: &str = "true";
}

/// `typ` of the restart cookie's token.
pub const RESTART_TOKEN_TYPE: &str = "restart+jwt";

/// `typ` of the identity cookie's token.
pub const IDENTITY_TOKEN_TYPE: &str = "identity+jwt";

/// `typ` of the logout confirmation form's token.
pub const LOGOUT_CONFIRMATION_TOKEN_TYPE: &str = "logout-confirmation+jwt";

/// Form fields of the pages this crate answers itself.
pub mod field {
    /// The logout confirmation form's token.
    pub const LOGOUT_CONFIRMATION: &str = "confirmation";
}

/// Details of logout events.
pub mod event_detail {
    pub const REDIRECT_URI: &str = "redirect_uri";
}

/// `acr` values: a reused single sign-on session, or an authentication in this request.
pub mod acr {
    pub const SSO: &str = "0";
    pub const AUTHENTICATED: &str = "1";
}

/// `error` values of failed login events.
pub mod event_error {
    pub const INVALID_CREDENTIALS: &str = "invalid_user_credentials";
    pub const USER_DISABLED: &str = "user_disabled";
    pub const USER_LOCKED: &str = "user_temporarily_disabled";
    pub const UNKNOWN_USER: &str = "user_not_found";
    pub const CREDENTIAL_SETUP_REQUIRED: &str = "credential_setup_required";
    pub const NOT_AUTHENTICATED: &str = "not_authenticated";
    pub const ACCESS_DENIED: &str = "access_denied";
}

/// Random bytes in the browser binding secret.
pub const BINDING_BYTES: usize = 32;
