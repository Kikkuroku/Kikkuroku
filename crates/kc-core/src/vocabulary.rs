//! Names of built-in realm entities that only this crate uses.

/// Namespaces of the names that built-in entity ids are derived from.
pub(crate) mod id_namespace {
    pub(crate) const ROLE: &str = "role";
    pub(crate) const CLIENT: &str = "client";
    /// Followed by the owning client's `client_id`, a separator and the role name.
    pub(crate) const CLIENT_ROLE: &str = "client-role";
    pub(crate) const CLIENT_SCOPE: &str = "client-scope";
    pub(crate) const FLOW: &str = "flow";
    pub(crate) const REQUIRED_ACTION: &str = "required-action";
}

/// Protocol mappers of the built-in client scopes.
pub(crate) mod mapper {
    pub(crate) const SUBJECT: &str = "sub";
    pub(crate) const ADMIN_API_AUDIENCE: &str = "admin api audience";
    pub(crate) const AUTH_TIME: &str = "auth_time";
    pub(crate) const FULL_NAME: &str = "full name";
    pub(crate) const USERNAME: &str = "username";
    pub(crate) const GIVEN_NAME: &str = "given name";
    pub(crate) const FAMILY_NAME: &str = "family name";
    pub(crate) const MIDDLE_NAME: &str = "middle name";
    pub(crate) const NICKNAME: &str = "nickname";
    pub(crate) const PROFILE: &str = "profile";
    pub(crate) const PICTURE: &str = "picture";
    pub(crate) const WEBSITE: &str = "website";
    pub(crate) const GENDER: &str = "gender";
    pub(crate) const BIRTHDATE: &str = "birthdate";
    pub(crate) const ZONEINFO: &str = "zoneinfo";
    pub(crate) const LOCALE: &str = "locale";
    pub(crate) const UPDATED_AT: &str = "updated at";
    pub(crate) const EMAIL: &str = "email";
    pub(crate) const EMAIL_VERIFIED: &str = "email verified";
    pub(crate) const REALM_ROLES: &str = "realm roles";
    pub(crate) const CLIENT_ROLES: &str = "client roles";
    pub(crate) const AUDIENCE_RESOLVE: &str = "audience resolve";
    pub(crate) const ALLOWED_WEB_ORIGINS: &str = "allowed web origins";
    pub(crate) const ACR_LOA_LEVEL: &str = "acr loa level";
    pub(crate) const AMR: &str = "amr";
    pub(crate) const ADDRESS: &str = "address";
    pub(crate) const PHONE_NUMBER: &str = "phone number";
    pub(crate) const PHONE_NUMBER_VERIFIED: &str = "phone number verified";
    pub(crate) const ORGANIZATION: &str = "organization";
}

/// Sub-flows of the built-in authentication flows.
pub(crate) mod sub_flow {
    pub(crate) const ORGANIZATION: &str = "organization";
    pub(crate) const FORMS: &str = "forms";
    pub(crate) const CONDITIONAL_SECOND_FACTOR: &str = "conditional 2fa";
    pub(crate) const REGISTRATION_FORM: &str = "registration form";
    pub(crate) const CONDITIONAL_OTP: &str = "conditional otp";
    pub(crate) const USER_CREATION_OR_LINKING: &str = "user creation or linking";
    pub(crate) const EXISTING_ACCOUNT: &str = "handle existing account";
    pub(crate) const ACCOUNT_VERIFICATION: &str = "account verification options";
    pub(crate) const REAUTHENTICATION: &str = "verify existing account by re-authentication";
}

pub(crate) mod separator {
    /// Between namespace and name in the name a built-in entity id is derived from.
    pub(crate) const ID_NAMESPACE: &str = ":";
    /// Between the segments of a flow step's path.
    pub(crate) const STEP_PATH: &str = "/";
}

/// Message keys of password policy violations, shared by pages and APIs.
pub(crate) mod violation {
    /// Keycloak's message keys of password policy violations.
    pub(crate) mod key {
        pub(crate) const TOO_SHORT: &str = "invalidPasswordMinLengthMessage";
        pub(crate) const TOO_LONG: &str = "invalidPasswordMaxLengthMessage";
        pub(crate) const DIGITS: &str = "invalidPasswordMinDigitsMessage";
        pub(crate) const LOWERCASE: &str = "invalidPasswordMinLowerCaseCharsMessage";
        pub(crate) const UPPERCASE: &str = "invalidPasswordMinUpperCaseCharsMessage";
        pub(crate) const SPECIAL: &str = "invalidPasswordMinSpecialCharsMessage";
        pub(crate) const USERNAME: &str = "invalidPasswordNotUsernameMessage";
        pub(crate) const EMAIL: &str = "invalidPasswordNotEmailMessage";
        pub(crate) const PATTERN: &str = "invalidPasswordRegexPatternMessage";
        pub(crate) const HISTORY: &str = "invalidPasswordHistoryMessage";
        pub(crate) const CURRENT: &str = "invalidPasswordCurrentMessage";
        /// Keycloak's key for its password blacklist.
        pub(crate) const COMMON: &str = "invalidPasswordBlacklistedMessage";
        pub(crate) const CONTEXT_WORD: &str = "invalidPasswordContextWordMessage";
        pub(crate) const BREACHED: &str = "invalidPasswordBreachedMessage";
    }

    /// English messages; `{0}` is the rule's limit.
    pub(crate) mod template {
        pub(crate) const TOO_SHORT: &str = "must be at least {0} characters long";
        pub(crate) const TOO_LONG: &str = "must be at most {0} characters long";
        pub(crate) const DIGITS: &str = "must contain at least {0} digits";
        pub(crate) const LOWERCASE: &str = "must contain at least {0} lowercase letters";
        pub(crate) const UPPERCASE: &str = "must contain at least {0} uppercase letters";
        pub(crate) const SPECIAL: &str = "must contain at least {0} special characters";
        pub(crate) const USERNAME: &str = "must not contain the username";
        pub(crate) const EMAIL: &str = "must not contain the e-mail address";
        pub(crate) const PATTERN: &str = "does not match the required pattern";
        pub(crate) const HISTORY: &str = "must not be one of the last {0} passwords";
        pub(crate) const CURRENT: &str = "must differ from the current password";
        pub(crate) const COMMON: &str = "is too common";
        pub(crate) const CONTEXT_WORD: &str = "must not contain the organization's words";
        pub(crate) const BREACHED: &str = "appeared in a data breach";
    }
}

/// Ids of the password policy's rules, as Keycloak names its password policies.
pub(crate) mod password_rule {
    pub(crate) const NOT_USERNAME: &str = "notUsername";
    pub(crate) const NOT_EMAIL: &str = "notEmail";
    pub(crate) const HISTORY: &str = "passwordHistory";
    pub(crate) const NOT_BREACHED: &str = "notBreached";
}
