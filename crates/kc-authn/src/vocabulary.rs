//! Form field names and message keys of the login pages.

/// Form fields.
pub mod field {
    pub const USERNAME: &str = "username";
    pub const PASSWORD: &str = "password";
    pub const PASSWORD_NEW: &str = "password-new";
    pub const PASSWORD_CONFIRM: &str = "password-confirm";
    pub const OTP: &str = "otp";
    /// Checked ([`CHECKED`]) when the user wants a long-lived single sign-on session.
    pub const REMEMBER_ME: &str = "rememberMe";
    pub const CHECKED: &str = "on";
    /// [`CONSENT_ACCEPT`] grants consent; anything else denies it.
    pub const CONSENT: &str = "consent";
    pub const CONSENT_ACCEPT: &str = "accept";
    /// [`TERMS_ACCEPT`] accepts the terms; anything else declines them.
    pub const TERMS: &str = "terms";
    pub const TERMS_ACCEPT: &str = "accept";
}

/// Message keys, as in Keycloak's message bundles.
pub mod message {
    pub const INVALID_CREDENTIALS: &str = "invalidUserMessage";
    pub const ACCOUNT_DISABLED: &str = "accountDisabledMessage";
    pub const ACCOUNT_TEMPORARILY_LOCKED: &str = "accountTemporarilyDisabledMessage";
    pub const INVALID_OTP: &str = "invalidTotpMessage";
    pub const MISSING_USERNAME: &str = "missingUsernameMessage";
    pub const MISSING_PASSWORD: &str = "missingPasswordMessage";
    pub const PASSWORD_MISMATCH: &str = "notMatchPasswordMessage";
    pub const PASSWORD_POLICY: &str = "invalidPasswordGenericMessage";
    pub const SESSION_EXPIRED: &str = "expiredActionMessage";
    pub const AUTHENTICATION_FAILED: &str = "authenticationFailedMessage";
    pub const INVALID_REQUEST: &str = "invalidRequestMessage";
    pub const ACCESS_DENIED: &str = "access-denied";
}

/// Authentication session notes.
pub mod note {
    /// Alias of the required action whose page is shown.
    pub const REQUIRED_ACTION: &str = "required-action";
    /// The TOTP secret offered while the user sets up a code generator.
    pub const TOTP_SECRET: &str = "totp-secret";
    /// The name the user gave on an identifying form.
    pub const ATTEMPTED_USERNAME: &str = "attempted-username";
}

/// Between the values of a multi-valued step configuration entry.
pub const CONFIG_LIST_SEPARATOR: &str = "##";
