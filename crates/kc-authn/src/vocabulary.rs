//! Form field names and message keys of the login pages.

/// Form fields.
pub mod field {
    pub const USERNAME: &str = "username";
    pub const PASSWORD: &str = "password";
    pub const PASSWORD_CONFIRM: &str = "password-confirm";
    pub const OTP: &str = "otp";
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
}

/// Between the values of a multi-valued step configuration entry.
pub const CONFIG_LIST_SEPARATOR: &str = "##";
