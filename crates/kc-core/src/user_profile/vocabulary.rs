//! Message keys, limits, patterns and character sets of user profile validation.

/// Message keys of field errors, as in Keycloak's message bundles.
pub(crate) mod message {
    pub(crate) const REQUIRED: &str = "error-user-attribute-required";
    pub(crate) const MISSING_USERNAME: &str = "missingUsernameMessage";
    pub(crate) const MISSING_EMAIL: &str = "missingEmailMessage";
    pub(crate) const READ_ONLY: &str = "error-user-attribute-read-only";
    pub(crate) const READ_ONLY_USERNAME: &str = "readOnlyUsernameMessage";
    pub(crate) const USERNAME_EXISTS: &str = "usernameExistsMessage";
    pub(crate) const EMAIL_EXISTS: &str = "emailExistsMessage";
    pub(crate) const UNKNOWN_ATTRIBUTE: &str = "updateReadOnlyAttributesRejectedMessage";
    pub(crate) const VALUE_COUNT: &str = "error-invalid-multivalued-size";
    pub(crate) const LENGTH: &str = "error-invalid-length";
    pub(crate) const LENGTH_TOO_SHORT: &str = "error-invalid-length-too-short";
    pub(crate) const LENGTH_TOO_LONG: &str = "error-invalid-length-too-long";
    pub(crate) const PATTERN: &str = "error-pattern-no-match";
    pub(crate) const EMAIL: &str = "error-invalid-email";
    pub(crate) const URI: &str = "error-invalid-uri";
    pub(crate) const URI_SCHEME: &str = "error-invalid-uri-scheme";
    pub(crate) const NUMBER: &str = "error-invalid-number";
    pub(crate) const NUMBER_RANGE: &str = "error-number-out-of-range";
    pub(crate) const NUMBER_TOO_SMALL: &str = "error-number-out-of-range-too-small";
    pub(crate) const NUMBER_TOO_BIG: &str = "error-number-out-of-range-too-big";
    pub(crate) const DATE: &str = "error-invalid-date";
    pub(crate) const INVALID_VALUE: &str = "error-invalid-value";
    pub(crate) const PERSON_NAME_CHARACTERS: &str = "error-person-name-invalid-character";
    pub(crate) const USERNAME_CHARACTERS: &str = "error-username-invalid-character";
    pub(crate) const ORGANIZATION_DOMAIN: &str = "error-organization-email-domain";
}

/// English messages of field errors; `{0}` is the attribute, its parameters follow.
pub(crate) mod template {
    pub(crate) const REQUIRED: &str = "{0} is required";
    pub(crate) const READ_ONLY: &str = "{0} cannot be changed";
    pub(crate) const UNKNOWN_ATTRIBUTE: &str = "{0} is not part of the user profile";
    pub(crate) const VALUE_COUNT: &str = "{0} must have between {1} and {2} values";
    pub(crate) const LENGTH: &str = "{0} must be between {1} and {2} characters long";
    pub(crate) const LENGTH_TOO_SHORT: &str = "{0} must be at least {1} characters long";
    pub(crate) const LENGTH_TOO_LONG: &str = "{0} must be at most {2} characters long";
    pub(crate) const PATTERN: &str = "{0} does not match {1}";
    pub(crate) const EMAIL: &str = "{0} is not a valid e-mail address";
    pub(crate) const URI: &str = "{0} is not a valid URI";
    pub(crate) const URI_SCHEME: &str = "{0} uses a scheme that is not allowed";
    pub(crate) const NUMBER: &str = "{0} is not a number";
    pub(crate) const NUMBER_RANGE: &str = "{0} must be between {1} and {2}";
    pub(crate) const NUMBER_TOO_SMALL: &str = "{0} must be at least {1}";
    pub(crate) const NUMBER_TOO_BIG: &str = "{0} must be at most {2}";
    pub(crate) const DATE: &str = "{0} is not a valid date";
    pub(crate) const INVALID_VALUE: &str = "{0} has an invalid value";
    pub(crate) const PERSON_NAME_CHARACTERS: &str = "{0} contains characters names cannot have";
    pub(crate) const USERNAME_CHARACTERS: &str = "{0} contains characters usernames cannot have";
    pub(crate) const ALREADY_IN_USE: &str = "{0} is already in use";
    pub(crate) const ORGANIZATION_DOMAIN: &str = "{0} is in none of the organization's domains";
}

pub(crate) mod limit {
    /// Maximum length of values whose attribute has no length validation.
    pub(crate) const DEFAULT_MAX_LENGTH: u32 = 2048;
    /// Values a single-valued attribute may have.
    pub(crate) const SINGLE_VALUE: usize = 1;
    /// Characters before the last `@` of an e-mail address.
    pub(crate) const EMAIL_LOCAL_PART: usize = 64;
    /// Characters after the last `@` of an e-mail address.
    pub(crate) const EMAIL_DOMAIN: usize = 255;
}

/// Regular expressions, compiled once.
pub(crate) mod pattern {
    /// The value must consist of Latin and common (punctuation, digits) characters only.
    pub(crate) const USERNAME_SCRIPTS: &str = r"^[\p{sc=Latin}\p{sc=Common}]+$";
    /// Dot-separated atoms or quoted strings (RFC 5322 local part).
    pub(crate) const EMAIL_LOCAL_PART: &str = concat!(
        r#"(?i)^(?:[a-z0-9!#$%&'*+/=?^_`{|}~\x{80}-\x{FFFF}-]+|"(?:[a-z0-9!#$%&'*.(),<>\[\]:;  @+/=?^_`{|}~\x{80}-\x{FFFF}-]|\\\\|\\")+")"#,
        r#"(?:\.(?:[a-z0-9!#$%&'*+/=?^_`{|}~\x{80}-\x{FFFF}-]+|"(?:[a-z0-9!#$%&'*.(),<>\[\]:;  @+/=?^_`{|}~\x{80}-\x{FFFF}-]|\\\\|\\")+"))*$"#,
    );
    /// Dot-separated labels that do not start or end with `-`.
    pub(crate) const EMAIL_DOMAIN: &str = concat!(
        r"(?i)^(?:[a-z\x{80}-\x{FFFF}0-9!#$%&'*+/=?^`{|}~]-*)*[a-z\x{80}-\x{FFFF}0-9!#$%&'*+/=?^`{|}~]+",
        r"(?:\.(?:[a-z\x{80}-\x{FFFF}0-9!#$%&'*+/=?^`{|}~]-*)*[a-z\x{80}-\x{FFFF}0-9!#$%&'*+/=?^`{|}~]+)*$",
    );
    /// The whole value has to match a configured pattern.
    pub(crate) const ANCHOR_START: &str = "^(?:";
    pub(crate) const ANCHOR_END: &str = ")$";
}

pub(crate) mod character {
    /// Characters a person name must not contain, besides control characters and vertical
    /// whitespace.
    pub(crate) const PERSON_NAME_PROHIBITED: [char; 24] = [
        '<', '>', '&', '"', '$', '%', '!', '#', '?', '§', ';', '*', '~', '/', '\\', '|', '^', '=',
        '[', ']', '{', '}', '(', ')',
    ];
    /// Characters a username must not contain, besides control characters and whitespace.
    pub(crate) const USERNAME_PROHIBITED: [char; 28] = [
        '<', '>', '&', '"', '\'', '$', '%', '!', '#', '?', '§', ',', ';', ':', '*', '~', '/', '\\',
        '|', '^', '=', '[', ']', '{', '}', '(', ')', '`',
    ];
    pub(crate) const VERTICAL_WHITESPACE: [char; 7] = [
        '\n', '\u{b}', '\u{c}', '\r', '\u{85}', '\u{2028}', '\u{2029}',
    ];
    /// Between local part and domain of an e-mail address; the last one counts.
    pub(crate) const EMAIL_DOMAIN: char = '@';
    pub(crate) const ADDRESS_LITERAL_START: char = '[';
    pub(crate) const ADDRESS_LITERAL_END: char = ']';
    /// Before an IPv6 address literal in an e-mail domain.
    pub(crate) const IPV6_LITERAL_PREFIX: &str = "IPv6:";
}

pub(crate) mod format {
    /// ISO 8601 calendar date.
    pub(crate) const LOCAL_DATE: &str = "%Y-%m-%d";
}

/// Display name of the implicit `locale` attribute.
pub(crate) const LOCALE_DISPLAY_NAME: &str = "Locale";
