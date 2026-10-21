//! Template names, message keys and locales of the built-in theme.

pub mod template {
    pub const BASE: &str = "base.html";
    pub const MACROS: &str = "macros.html";
    pub const LOGIN: &str = "login.html";
    pub const USERNAME: &str = "username.html";
    pub const PASSWORD: &str = "password.html";
    pub const OTP: &str = "otp.html";
    pub const UPDATE_PASSWORD: &str = "update-password.html";
    pub const CONFIGURE_TOTP: &str = "configure-totp.html";
    pub const CONSENT: &str = "consent.html";
    pub const TERMS: &str = "terms.html";
    pub const DEVICE: &str = "device.html";
    pub const DEVICE_APPROVED: &str = "device-approved.html";
    pub const ERROR: &str = "error.html";
    pub const LOGOUT_CONFIRM: &str = "logout-confirm.html";
    pub const FRONTCHANNEL_LOGOUT: &str = "frontchannel-logout.html";
    pub const LOGGED_OUT: &str = "logged-out.html";
    pub const FORM_POST: &str = "form-post.html";
}

/// Message keys of password policy violations; the value replaces `{0}`.
pub mod violation {
    pub const TOO_SHORT: &str = "invalidPasswordMinLengthMessage";
    pub const TOO_LONG: &str = "invalidPasswordMaxLengthMessage";
    pub const DIGITS: &str = "invalidPasswordMinDigitsMessage";
    pub const LOWERCASE: &str = "invalidPasswordMinLowerCaseCharsMessage";
    pub const UPPERCASE: &str = "invalidPasswordMinUpperCaseCharsMessage";
    pub const SPECIAL: &str = "invalidPasswordMinSpecialCharsMessage";
    pub const USERNAME: &str = "invalidPasswordNotUsernameMessage";
    pub const EMAIL: &str = "invalidPasswordNotEmailMessage";
    pub const PATTERN: &str = "invalidPasswordRegexPatternMessage";
}

/// Locales with a built-in message bundle.
pub mod locale {
    pub const ENGLISH: &str = "en";
    pub const POLISH: &str = "pl";
    /// Used for keys missing in the requested bundle.
    pub const FALLBACK: &str = ENGLISH;
}
