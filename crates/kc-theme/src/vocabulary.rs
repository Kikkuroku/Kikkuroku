//! Template names, message keys and locales of the built-in theme.

pub mod template {
    pub const BASE: &str = "base.html";
    pub const MACROS: &str = "macros.html";
    pub const LOGIN: &str = "login.html";
    pub const USERNAME: &str = "username.html";
    pub const PASSWORD: &str = "password.html";
    pub const OTP: &str = "otp.html";
    pub const UPDATE_EMAIL: &str = "update-email.html";
    pub const SELECT_AUTHENTICATOR: &str = "select-authenticator.html";
    pub const UPDATE_PASSWORD: &str = "update-password.html";
    pub const CONFIGURE_TOTP: &str = "configure-totp.html";
    pub const CONSENT: &str = "consent.html";
    pub const TERMS: &str = "terms.html";
    pub const DELETE_CREDENTIAL: &str = "delete-credential.html";
    pub const DELETE_ACCOUNT: &str = "delete-account.html";
    pub const UPDATE_PROFILE: &str = "update-profile.html";
    pub const JOIN_ORGANIZATION: &str = "join-organization.html";
    pub const SELECT_ORGANIZATION: &str = "select-organization.html";
    pub const DEVICE: &str = "device.html";
    pub const DEVICE_APPROVED: &str = "device-approved.html";
    pub const REGISTER: &str = "register.html";
    pub const RESET_CREDENTIALS: &str = "reset-credentials.html";
    pub const HUMAN_CHECK: &str = "human-check.html";
    pub const EMAIL_SENT: &str = "email-sent.html";
    pub const VERIFY_EMAIL: &str = "verify-email.html";
    pub const REVIEW_PROFILE: &str = "review-profile.html";
    pub const CONFIRM_LINK_IDP: &str = "idp-confirm-link.html";
    pub const CONFIRM_CERTIFICATE: &str = "x509-confirm.html";
    pub const LINK_EMAIL_IDP: &str = "idp-link-email.html";
    pub const INFO: &str = "info.html";
    pub const CONFIRM_LINK: &str = "confirm-link.html";
    pub const WEBAUTHN_AUTHENTICATE: &str = "webauthn-authenticate.html";
    pub const WEBAUTHN_REGISTER: &str = "webauthn-register.html";
    pub const RECOVERY_CODE: &str = "recovery-code.html";
    pub const CONFIGURE_RECOVERY_CODES: &str = "configure-recovery-codes.html";
    pub const ERROR: &str = "error.html";
    pub const LOGOUT_CONFIRM: &str = "logout-confirm.html";
    pub const FRONTCHANNEL_LOGOUT: &str = "frontchannel-logout.html";
    pub const LOGGED_OUT: &str = "logged-out.html";
    pub const FORM_POST: &str = "form-post.html";
    /// A page a step component describes.
    pub const COMPONENT: &str = "component.html";
}

/// How user profile inputs render: controls and `input` types.
pub mod input {
    pub const INPUT: &str = "input";
    pub const TEXTAREA: &str = "textarea";
    pub const SELECT: &str = "select";
    /// A group of radio buttons.
    pub const RADIO: &str = "radio";
    /// No `type` attribute, for controls other than `input`.
    pub const NO_TYPE: &str = "";
    pub const TEXT: &str = "text";
    pub const EMAIL: &str = "email";
    pub const TEL: &str = "tel";
    pub const URL: &str = "url";
    pub const NUMBER: &str = "number";
    pub const RANGE: &str = "range";
    pub const DATE_TIME_LOCAL: &str = "datetime-local";
    pub const DATE: &str = "date";
    pub const MONTH: &str = "month";
    pub const WEEK: &str = "week";
    pub const TIME: &str = "time";
    pub const PASSWORD: &str = "password";
    pub const CHECKBOX: &str = "checkbox";
    /// The `inputmode` of one-time codes.
    pub const NUMERIC: &str = "numeric";

    /// Where a reference to a theme text starts and ends: `${key}`.
    pub const REFERENCE_START: &str = "${";
    pub const REFERENCE_END: &str = "}";
}

/// `autocomplete` tokens of user profile attributes on forms.
pub mod autocomplete {
    use kc_model::vocabulary::attribute;

    pub const ONE_TIME_CODE: &str = "one-time-code";

    pub const BY_ATTRIBUTE: [(&str, &str); 4] = [
        (attribute::USERNAME, "username"),
        (attribute::EMAIL, "email"),
        (attribute::FIRST_NAME, "given-name"),
        (attribute::LAST_NAME, "family-name"),
    ];
}

/// The folders of an operator's theme directory.
pub mod directory {
    /// Templates, replacing the built-in ones of the same name.
    pub const TEMPLATES: &str = "templates";
    /// Files the pages load, replacing the built-in ones of the same name.
    pub const STATIC: &str = "static";
    /// Between a folder and a file name in the paths of theme files.
    pub const SEPARATOR: &str = "/";
}

/// Files the pages load, by name.
pub mod asset {
    pub const STYLESHEET: &str = "login.css";
    pub const WEBAUTHN: &str = "webauthn.js";
    /// The stylesheet of the realm's theme settings.
    pub const REALM_STYLESHEET: &str = "realm.css";
}

/// Locales with a built-in message bundle.
pub mod locale {
    pub const ENGLISH: &str = "en";
    pub const POLISH: &str = "pl";
    /// Used for keys missing in the requested bundle.
    pub const FALLBACK: &str = ENGLISH;
}
