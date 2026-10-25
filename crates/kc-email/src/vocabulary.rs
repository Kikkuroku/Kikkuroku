//! Template names, message keys, locales and separators of the built-in e-mails.

/// Templates of the built-in e-mails; those ending in [`HTML_EXTENSION`](template::HTML_EXTENSION)
/// are HTML-escaped.
pub mod template {
    pub const HTML_EXTENSION: &str = ".html";
    pub const BASE: &str = "base.html";

    pub mod verify_email {
        pub const SUBJECT: &str = "verify-email/subject.txt";
        pub const TEXT: &str = "verify-email/body.txt";
        pub const HTML: &str = "verify-email/body.html";
    }

    pub mod update_email {
        pub const SUBJECT: &str = "update-email/subject.txt";
        pub const TEXT: &str = "update-email/body.txt";
        pub const HTML: &str = "update-email/body.html";
    }

    pub mod execute_actions {
        pub const SUBJECT: &str = "execute-actions/subject.txt";
        pub const TEXT: &str = "execute-actions/body.txt";
        pub const HTML: &str = "execute-actions/body.html";
    }

    pub mod password_reset {
        pub const SUBJECT: &str = "password-reset/subject.txt";
        pub const TEXT: &str = "password-reset/body.txt";
        pub const HTML: &str = "password-reset/body.html";
    }

    pub mod organization_invitation {
        pub const SUBJECT: &str = "organization-invitation/subject.txt";
        pub const TEXT: &str = "organization-invitation/body.txt";
        pub const HTML: &str = "organization-invitation/body.html";
    }

    pub mod link_account {
        pub const SUBJECT: &str = "link-account/subject.txt";
        pub const TEXT: &str = "link-account/body.txt";
        pub const HTML: &str = "link-account/body.html";
    }

    pub mod test_connection {
        pub const SUBJECT: &str = "test-connection/subject.txt";
        pub const TEXT: &str = "test-connection/body.txt";
        pub const HTML: &str = "test-connection/body.html";
    }

    pub mod event {
        pub const SUBJECT: &str = "event/subject.txt";
        pub const TEXT: &str = "event/body.txt";
        pub const HTML: &str = "event/body.html";
    }
}

/// Message keys of the e-mails telling users of events on their account, as Keycloak names
/// them.
pub mod event_message {
    pub const LOGIN_ERROR_SUBJECT: &str = "eventLoginErrorSubject";
    pub const LOGIN_ERROR_BODY: &str = "eventLoginErrorBody";
    pub const UPDATE_PASSWORD_SUBJECT: &str = "eventUpdatePasswordSubject";
    pub const UPDATE_PASSWORD_BODY: &str = "eventUpdatePasswordBody";
    pub const UPDATE_TOTP_SUBJECT: &str = "eventUpdateTotpSubject";
    pub const UPDATE_TOTP_BODY: &str = "eventUpdateTotpBody";
    pub const REMOVE_TOTP_SUBJECT: &str = "eventRemoveTotpSubject";
    pub const REMOVE_TOTP_BODY: &str = "eventRemoveTotpBody";
    pub const UPDATE_CREDENTIAL_SUBJECT: &str = "eventUpdateCredentialSubject";
    pub const UPDATE_CREDENTIAL_BODY: &str = "eventUpdateCredentialBody";
    pub const REMOVE_CREDENTIAL_SUBJECT: &str = "eventRemoveCredentialSubject";
    pub const REMOVE_CREDENTIAL_BODY: &str = "eventRemoveCredentialBody";
    pub const TEMPORARY_LOCKOUT_SUBJECT: &str = "eventUserDisabledByTemporaryLockoutSubject";
    pub const TEMPORARY_LOCKOUT_BODY: &str = "eventUserDisabledByTemporaryLockoutBody";
    pub const PERMANENT_LOCKOUT_SUBJECT: &str = "eventUserDisabledByPermanentLockoutSubject";
    pub const PERMANENT_LOCKOUT_BODY: &str = "eventUserDisabledByPermanentLockoutBody";
    /// Stands in for the address an event came from when it is not known.
    pub const UNKNOWN_ADDRESS: &str = "eventUnknownAddress";
}

/// Message keys of time periods; the full key appends a [`plural`] category, the value
/// replaces `{0}`.
pub mod time_period {
    pub const MINUTES: &str = "timePeriodUnit.minutes";
    pub const HOURS: &str = "timePeriodUnit.hours";
    pub const DAYS: &str = "timePeriodUnit.days";
}

/// CLDR plural categories used in message keys.
pub mod plural {
    pub const ONE: &str = "one";
    pub const FEW: &str = "few";
    pub const MANY: &str = "many";
    pub const OTHER: &str = "other";
}

/// Locales with a built-in message bundle.
pub mod locale {
    pub const ENGLISH: &str = "en";
    pub const POLISH: &str = "pl";
    /// Used for keys missing in the requested bundle.
    pub const FALLBACK: &str = ENGLISH;
}

pub(crate) mod filter {
    /// Replaces `{0}`, `{1}`, ... of a message with the filter's arguments.
    pub(crate) const FILL: &str = "fill";
}

pub(crate) mod separator {
    /// Between the words of a header field.
    pub(crate) const WORD: &str = " ";
    /// Between the language and the further subtags of a locale.
    pub(crate) const LOCALE_SUBTAG: char = '-';
    /// Between a message key and its plural category.
    pub(crate) const PLURAL_CATEGORY: char = '.';
    pub(crate) const PLACEHOLDER_OPEN: char = '{';
    pub(crate) const PLACEHOLDER_CLOSE: char = '}';
}
