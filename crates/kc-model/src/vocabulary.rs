//! Names shared between the domain model, realm bootstrap and the protocols.

/// OpenID Connect and JWT claim names.
pub mod claim {
    pub const ISSUER: &str = "iss";
    pub const SUBJECT: &str = "sub";
    pub const AUDIENCE: &str = "aud";
    pub const EXPIRES_AT: &str = "exp";
    pub const ISSUED_AT: &str = "iat";
    pub const NOT_BEFORE: &str = "nbf";
    pub const JWT_ID: &str = "jti";
    pub const TYPE: &str = "typ";
    pub const AUTHORIZED_PARTY: &str = "azp";
    pub const CLIENT_ID: &str = "client_id";
    pub const SESSION_ID: &str = "sid";
    /// The security events a token reports, e.g. a logout (RFC 8417).
    pub const EVENTS: &str = "events";
    /// The party acting for the subject (RFC 8693 section 4.1).
    pub const ACTOR: &str = "act";
    /// The party allowed to act for the subject (RFC 8693 section 4.4).
    pub const MAY_ACT: &str = "may_act";
    /// The key a token is bound to (RFC 7800, RFC 9449 section 6).
    pub const CONFIRMATION: &str = "cnf";
    /// The permissions a resource server granted, in a requesting party token.
    pub const AUTHORIZATION: &str = "authorization";
    /// Client roles by client id.
    pub const RESOURCE_ACCESS: &str = "resource_access";
    pub const SCOPE: &str = "scope";
    pub const NONCE: &str = "nonce";
    pub const ACCESS_TOKEN_HASH: &str = "at_hash";
    pub const CODE_HASH: &str = "c_hash";
    pub const AUTH_TIME: &str = "auth_time";
    pub const ACR: &str = "acr";
    pub const AMR: &str = "amr";
    pub const NAME: &str = "name";
    pub const GIVEN_NAME: &str = "given_name";
    pub const FAMILY_NAME: &str = "family_name";
    pub const MIDDLE_NAME: &str = "middle_name";
    pub const NICKNAME: &str = "nickname";
    pub const PREFERRED_USERNAME: &str = "preferred_username";
    pub const PROFILE: &str = "profile";
    pub const PICTURE: &str = "picture";
    pub const WEBSITE: &str = "website";
    pub const GENDER: &str = "gender";
    pub const BIRTHDATE: &str = "birthdate";
    pub const ZONEINFO: &str = "zoneinfo";
    pub const LOCALE: &str = "locale";
    pub const UPDATED_AT: &str = "updated_at";
    pub const EMAIL: &str = "email";
    pub const EMAIL_VERIFIED: &str = "email_verified";
    pub const PHONE_NUMBER: &str = "phone_number";
    pub const PHONE_NUMBER_VERIFIED: &str = "phone_number_verified";
    pub const ADDRESS: &str = "address";
    pub const ALLOWED_ORIGINS: &str = "allowed-origins";
    pub const REALM_ROLES: &str = "realm_access.roles";
    pub const CLIENT_ROLES: &str = "resource_access.${client_id}.roles";
    pub const ORGANIZATION: &str = "organization";
    /// Members of an organization's entry in a detailed organization claim.
    pub mod organization {
        pub const ID: &str = "id";
        pub const GROUPS: &str = "groups";
        pub const REALM_ACCESS: &str = "realm_access";
        pub const RESOURCE_ACCESS: &str = "resource_access";
        pub const ROLES: &str = "roles";
    }

    /// Members of the `address` claim (OIDC Core 5.1.1).
    pub mod address {
        pub const FORMATTED: &str = "formatted";
        pub const STREET_ADDRESS: &str = "street_address";
        pub const LOCALITY: &str = "locality";
        pub const REGION: &str = "region";
        pub const POSTAL_CODE: &str = "postal_code";
        pub const COUNTRY: &str = "country";
    }
}

/// User profile attribute names.
pub mod attribute {
    pub const USERNAME: &str = "username";
    pub const EMAIL: &str = "email";
    pub const FIRST_NAME: &str = "firstName";
    pub const LAST_NAME: &str = "lastName";
    pub const MIDDLE_NAME: &str = "middleName";
    pub const NICKNAME: &str = "nickname";
    pub const PROFILE: &str = "profile";
    pub const PICTURE: &str = "picture";
    pub const WEBSITE: &str = "website";
    pub const GENDER: &str = "gender";
    pub const BIRTHDATE: &str = "birthdate";
    pub const ZONEINFO: &str = "zoneinfo";
    pub const LOCALE: &str = "locale";
    pub const UPDATED_AT: &str = "updatedAt";
    pub const PHONE_NUMBER: &str = "phoneNumber";
    pub const PHONE_NUMBER_VERIFIED: &str = "phoneNumberVerified";

    /// Attributes the `address` claim is built from.
    pub mod address {
        pub const FORMATTED: &str = "formatted";
        pub const STREET: &str = "street";
        pub const LOCALITY: &str = "locality";
        pub const REGION: &str = "region";
        pub const POSTAL_CODE: &str = "postal_code";
        pub const COUNTRY: &str = "country";
    }
}

/// Scope values with a protocol meaning, and the built-in client scopes.
/// Names of the built-in client profiles (Keycloak's global profiles).
pub mod client_profile {
    pub const FAPI_2_SECURITY: &str = "fapi-2-security-profile";
    pub const FAPI_2_MESSAGE_SIGNING: &str = "fapi-2-message-signing";
    pub const FAPI_2_DPOP_SECURITY: &str = "fapi-2-dpop-security-profile";
    pub const FAPI_2_DPOP_MESSAGE_SIGNING: &str = "fapi-2-dpop-message-signing";
    pub const OAUTH_2_1_CONFIDENTIAL: &str = "oauth-2-1-for-confidential-client";
    pub const OAUTH_2_1_PUBLIC: &str = "oauth-2-1-for-public-client";
}

pub mod scope {
    /// Asks for an ID token; not a client scope.
    pub const OPENID: &str = "openid";
    pub const BASIC: &str = "basic";
    pub const PROFILE: &str = "profile";
    pub const EMAIL: &str = "email";
    pub const ROLES: &str = "roles";
    pub const WEB_ORIGINS: &str = "web-origins";
    pub const ACR: &str = "acr";
    pub const ADDRESS: &str = "address";
    pub const PHONE: &str = "phone";
    pub const OFFLINE_ACCESS: &str = "offline_access";
    pub const ORGANIZATION: &str = "organization";
    /// Lets a user act for the signed-in one (`delegation:user:<username>`).
    pub const USER_DELEGATION: &str = "delegation:user";
    /// Lets a client's service account act for the signed-in user
    /// (`delegation:client:<client id>`).
    pub const CLIENT_DELEGATION: &str = "delegation:client";
    /// Grants the admin API's audience; not a realm default.
    pub const ADMIN_API: &str = "admin-api";
}

/// Details of login events shared by the crates recording them.
pub mod event_detail {
    /// The organization a membership event is about.
    pub const ORGANIZATION: &str = "org_id";
}

/// `error` values of failed login events shared by the crates recording them.
pub mod event_error {
    pub const INVALID_CREDENTIALS: &str = "invalid_user_credentials";
}

/// Values of `kc_action_status`.
pub mod action_status {
    pub const SUCCESS: &str = "success";
    pub const CANCELLED: &str = "cancelled";
    pub const ERROR: &str = "error";
}

pub mod audience {
    /// The admin API accepts only access tokens for it.
    pub const ADMIN_API: &str = "admin-api";
}

/// Built-in realm roles.
pub mod role {
    pub const OFFLINE_ACCESS: &str = "offline_access";
    /// Followed by the lower-cased realm name.
    pub const DEFAULT_ROLES_PREFIX: &str = "default-roles-";
}

/// Kinds of built-in components (`provider_type`) and their providers.
pub mod component {
    pub const USER_FEDERATION: &str = "user-federation";
    pub const LDAP: &str = "ldap";
    /// The kind of the mappers below an LDAP provider.
    pub const LDAP_MAPPER: &str = "ldap-mapper";

    /// Membership mappers' settings.
    pub mod membership {
        pub const FIELD_PATTERN: &str = "pattern";
        pub const FIELD_RULES: &str = "rules";
        pub const FIELD_TRANSLATION: &str = "translation";
        pub const FIELD_TARGET: &str = "target";
        pub const FIELD_OBJECT_CLASSES: &str = "objectClasses";
        pub const FIELD_GROUPS_DN: &str = "groupsDn";
        pub const FIELD_NESTING: &str = "nesting";
        pub const FIELD_EDITS: &str = "edits";
        /// Wrapped around name patterns to match whole names only.
        pub const ANCHOR_START: &str = "^(?:";
        pub const ANCHOR_END: &str = ")$";
    }

    /// LDAP mappers by provider id.
    pub mod mapper {
        pub const ATTRIBUTE: &str = "user-attribute";
        pub const FULL_NAME: &str = "full-name";
        pub const HARDCODED_ATTRIBUTE: &str = "hardcoded-attribute";
        pub const HARDCODED_ROLE: &str = "hardcoded-role";
        pub const HARDCODED_GROUP: &str = "hardcoded-group";
        pub const HARDCODED_LDAP_ATTRIBUTE: &str = "hardcoded-ldap-attribute";
        pub const MEMBERSHIP: &str = "membership";
        pub const ACCOUNT_CONTROL: &str = "ad-account-control";
        /// The name of the account control mapper Active Directory providers start with.
        pub const ACCOUNT_CONTROL_NAME: &str = "account controls";
        /// The field of a mapper naming the user attribute it sets.
        pub const FIELD_ATTRIBUTE: &str = "attribute";
        /// The field of a mapper holding the value it writes.
        pub const FIELD_VALUE: &str = "value";
        /// The mappers a new provider starts with: name, user attribute, LDAP attribute.
        pub const DEFAULTS: [(&str, &str, &str); 3] = [
            ("email", crate::vocabulary::attribute::EMAIL, "mail"),
            (
                "first name",
                crate::vocabulary::attribute::FIRST_NAME,
                "givenName",
            ),
            ("last name", crate::vocabulary::attribute::LAST_NAME, "sn"),
        ];
    }
}

/// LDAP URLs (RFC 4516) and distinguished names (RFC 4514).
pub mod ldap {
    pub const SCHEME: &str = "ldap";
    /// LDAP over TLS from the start.
    pub const TLS_SCHEME: &str = "ldaps";
    pub const PORT: u16 = 389;
    pub const TLS_PORT: u16 = 636;
    pub const ROOT_PATH: &str = "/";
    pub const ESCAPE: char = '\\';
    /// The characters an [`ESCAPE`] may precede in a distinguished name besides two hex digits
    /// (RFC 4514 section 3).
    pub const ESCAPABLE: [char; 10] = ['"', '+', ',', ';', '<', '>', ESCAPE, ' ', '#', '='];
    pub const RDN_SEPARATOR: char = ',';
    /// Joins the pairs of a multi-valued relative name.
    pub const MULTI_VALUE_SEPARATOR: char = '+';
    pub const TYPE_VALUE_SEPARATOR: char = '=';
    pub const DESCRIPTOR_HYPHEN: char = '-';
    pub const OID_SEPARATOR: char = '.';
    /// Separates the domain and the user of an Active Directory down-level logon name.
    pub const DOWN_LEVEL_SEPARATOR: char = '\\';
    /// Separates the user and the domain of a user principal name.
    pub const PRINCIPAL_SEPARATOR: char = '@';
    /// Characters an Active Directory account name and its domain do without.
    pub const ACCOUNT_RESERVED: [char; 4] = [
        DOWN_LEVEL_SEPARATOR,
        PRINCIPAL_SEPARATOR,
        TYPE_VALUE_SEPARATOR,
        RDN_SEPARATOR,
    ];
}

/// SAML 2.0 identifiers (SAML 2.0 Bindings and Core).
pub mod saml {
    pub mod binding {
        pub const HTTP_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
        pub const HTTP_REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
    }

    /// How attribute names are read (`NameFormat`).
    pub mod attribute_format {
        pub const BASIC: &str = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic";
        pub const URI: &str = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri";
        pub const UNSPECIFIED: &str = "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified";
    }

    pub mod name_id {
        pub const UNSPECIFIED: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";
        pub const EMAIL_ADDRESS: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
        pub const PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
        pub const TRANSIENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
    }
}

/// `grant_type` values (RFC 6749, RFC 7523, RFC 8628, RFC 8693, OpenID CIBA).
pub mod grant_type {
    pub const AUTHORIZATION_CODE: &str = "authorization_code";
    pub const REFRESH_TOKEN: &str = "refresh_token";
    pub const CLIENT_CREDENTIALS: &str = "client_credentials";
    pub const DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
    pub const CIBA: &str = "urn:openid:params:grant-type:ciba";
    pub const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
    pub const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    pub const UMA_TICKET: &str = "urn:ietf:params:oauth:grant-type:uma-ticket";
}

/// OAuth 2.0 parameters of the token requests the realm sends to identity providers (RFC 6749,
/// RFC 7636, RFC 7523); providers' extra parameters may not take these names.
pub mod token_request {
    pub const RESERVED: [&str; 13] = [
        "grant_type",
        "code",
        "redirect_uri",
        "code_verifier",
        "client_id",
        "client_secret",
        "client_assertion",
        "client_assertion_type",
        "refresh_token",
        "scope",
        "username",
        "password",
        "assertion",
    ];
}

/// The built-in public client administrators sign in with from a terminal (device grant).
pub mod admin_cli {
    pub const CLIENT_ID: &str = "admin-cli";
}

/// The built-in public client of admin realms that browser admin UIs sign in with.
pub mod admin_ui {
    pub const CLIENT_ID: &str = "admin-ui";
}

/// The client whose roles let users manage their own account, and those roles.
pub mod account {
    pub const CLIENT_ID: &str = "account";

    pub mod role {
        /// Lets users read their account through the account API.
        pub const VIEW_PROFILE: &str = "view-profile";
        /// Lets users change their account through the account API.
        pub const MANAGE_ACCOUNT: &str = "manage-account";
        /// Lets users delete their own account.
        pub const DELETE_ACCOUNT: &str = "delete-account";
    }
}

/// Usernames of service accounts: this prefix and the client's `client_id`.
pub const SERVICE_ACCOUNT_PREFIX: &str = "service-account-";

/// The built-in client holding a realm's admin roles, and those roles.
pub mod management {
    pub const CLIENT_ID: &str = "realm-management";

    pub mod role {
        /// Composite of every other admin role.
        pub const REALM_ADMIN: &str = "realm-admin";
        pub const VIEW_REALM: &str = "view-realm";
        pub const MANAGE_REALM: &str = "manage-realm";
        pub const VIEW_CLIENTS: &str = "view-clients";
        pub const MANAGE_CLIENTS: &str = "manage-clients";
        pub const VIEW_USERS: &str = "view-users";
        pub const MANAGE_USERS: &str = "manage-users";
        pub const VIEW_EVENTS: &str = "view-events";
        pub const MANAGE_EVENTS: &str = "manage-events";
        pub const VIEW_ORGANIZATIONS: &str = "view-organizations";
        pub const MANAGE_ORGANIZATIONS: &str = "manage-organizations";
        pub const VIEW_IDENTITY_PROVIDERS: &str = "view-identity-providers";
        pub const MANAGE_IDENTITY_PROVIDERS: &str = "manage-identity-providers";
        pub const IMPERSONATION: &str = "impersonation";
        pub const QUERY_USERS: &str = "query-users";
        pub const QUERY_GROUPS: &str = "query-groups";
        pub const QUERY_CLIENTS: &str = "query-clients";
        pub const QUERY_REALMS: &str = "query-realms";
        /// Only in admin realms: the realms of the tenant, or of every tenant.
        pub const VIEW_REALMS: &str = "view-realms";
        pub const MANAGE_REALMS: &str = "manage-realms";
        /// Only in the system tenant's admin realm: the installation's tenants.
        pub const VIEW_TENANTS: &str = "view-tenants";
        pub const MANAGE_TENANTS: &str = "manage-tenants";
    }
}

/// Aliases of the built-in authentication flows.
pub mod flow {
    pub const BROWSER: &str = "browser";
    pub const REGISTRATION: &str = "registration";
    pub const RESET_CREDENTIALS: &str = "reset-credentials";
    pub const CLIENTS: &str = "clients";
    /// Run for an identity a provider vouches for that is not linked to an account yet.
    pub const FIRST_BROKER_LOGIN: &str = "first-broker-login";
}

/// Provider ids of the built-in authenticators and forms.
pub mod authenticator {
    pub const COOKIE: &str = "auth-cookie";
    pub const IDENTITY_PROVIDER_REDIRECTOR: &str = "identity-provider-redirector";
    pub const ORGANIZATION: &str = "organization";
    pub const CONDITIONAL_USER_CONFIGURED: &str = "conditional-user-configured";
    pub const CONDITIONAL_CREDENTIAL: &str = "conditional-credential";
    pub const CONDITIONAL_USER_ROLE: &str = "conditional-user-role";
    pub const CONDITIONAL_USER_ATTRIBUTE: &str = "conditional-user-attribute";
    pub const CONDITIONAL_ORGANIZATION_ATTRIBUTE: &str = "conditional-organization-attribute";
    pub const CONDITIONAL_CLIENT_SCOPE: &str = "conditional-client-scope";
    pub const CONDITIONAL_SUB_FLOW_EXECUTED: &str = "conditional-sub-flow-executed";
    pub const CONDITIONAL_LEVEL_OF_AUTHENTICATION: &str = "conditional-level-of-authentication";
    pub const ALLOW_ACCESS: &str = "allow-access-authenticator";
    pub const DENY_ACCESS: &str = "deny-access-authenticator";
    pub const USER_SESSION_LIMITS: &str = "user-session-limits";
    pub const USERNAME_PASSWORD_FORM: &str = "auth-username-password-form";
    pub const USERNAME_FORM: &str = "auth-username-form";
    pub const PASSWORD_FORM: &str = "auth-password-form";
    pub const OTP_FORM: &str = "auth-otp-form";
    pub const WEBAUTHN: &str = "webauthn-authenticator";
    pub const WEBAUTHN_PASSWORDLESS: &str = "webauthn-authenticator-passwordless";
    pub const RECOVERY_CODE_FORM: &str = "auth-recovery-authn-code-form";
    pub const REGISTRATION_PAGE_FORM: &str = "registration-page-form";
    pub const REGISTRATION_USER_CREATION: &str = "registration-user-creation";
    pub const REGISTRATION_PASSWORD: &str = "registration-password-action";
    pub const REGISTRATION_HUMAN_CHECK: &str = "registration-human-check";
    pub const HUMAN_CHECK: &str = "human-check";
    pub const REGISTRATION_TERMS_AND_CONDITIONS: &str = "registration-terms-and-conditions";
    pub const RESET_CREDENTIALS_CHOOSE_USER: &str = "reset-credentials-choose-user";
    pub const RESET_CREDENTIAL_EMAIL: &str = "reset-credential-email";
    pub const RESET_PASSWORD: &str = "reset-password";
    pub const RESET_OTP: &str = "reset-otp";
    pub const CLIENT_SECRET: &str = "client-secret";
    pub const CLIENT_JWT: &str = "client-jwt";
    pub const IDP_REVIEW_PROFILE: &str = "idp-review-profile";
    pub const IDP_CREATE_USER_IF_UNIQUE: &str = "idp-create-user-if-unique";
    pub const IDP_AUTO_LINK: &str = "idp-auto-link";
    pub const IDP_CONFIRM_LINK: &str = "idp-confirm-link";
    pub const IDP_EMAIL_VERIFICATION: &str = "idp-email-verification";
    /// Signs the user in with the browser's TLS client certificate.
    pub const X509_USERNAME: &str = "auth-x509-client-username-form";

    /// Configuration keys of authenticators.
    pub mod config {
        /// `conditional-credential`: the credential types the condition looks at.
        pub const CREDENTIALS: &str = "credentials";
        /// `conditional-credential`: whether the user must (`true`) or must not (`false`) have
        /// one of the credentials.
        pub const INCLUDED: &str = "included";
        /// Conditions: inverts the result.
        pub const NEGATE: &str = "negate";
        /// `conditional-user-role`: a realm role by name, or a client role as `client.role`.
        pub const ROLE: &str = "role";
        /// `conditional-user-attribute`, `conditional-organization-attribute`: the attribute;
        /// for users, built-in profile attributes included.
        pub const ATTRIBUTE: &str = "attribute";
        /// Attribute conditions: the value one of the attribute's values has to be.
        pub const EXPECTED_VALUE: &str = "expected_value";
        /// Attribute conditions: whether `expected_value` is a regular expression the whole
        /// value has to match.
        pub const REGEX: &str = "regex";
        /// `conditional-client-scope`: the client scope the client has to be requesting.
        pub const CLIENT_SCOPE: &str = "client_scope";
        /// `conditional-sub-flow-executed`: the name of the sub-flow.
        pub const SUB_FLOW: &str = "sub_flow";
        /// `conditional-sub-flow-executed`: one of the [`check_result`](super::check_result)
        /// values.
        pub const CHECK_RESULT: &str = "check_result";
        /// `deny-access-authenticator`: the key of the message shown instead of the default.
        pub const ERROR_MESSAGE: &str = "error_message";
        /// `identity-provider-redirector`: the alias of the provider to use without a hint.
        pub const DEFAULT_PROVIDER: &str = "default_provider";
        /// `human-check`, `registration-human-check`: the id of the human check to run; its
        /// own keys (site key, secret, …) sit next to it.
        pub const HUMAN_CHECK: &str = "human_check";
        /// `conditional-level-of-authentication`: the level its sub-flow authenticates at.
        pub const LEVEL: &str = "level";
        /// `auth-x509-client-username-form`: which part of the certificate names the user,
        /// one of the [`x509_mapping`](super::x509_mapping) values.
        pub const MAPPING_SOURCE: &str = "mapping_source";
        /// `auth-x509-client-username-form`: how that name finds the user, one of the
        /// [`x509_lookup`](super::x509_lookup) values.
        pub const USER_LOOKUP: &str = "user_lookup";
        /// `auth-x509-client-username-form`: the attribute holding the name, for the
        /// `attribute` lookup.
        pub const USER_ATTRIBUTE: &str = "user_attribute";
        /// `auth-x509-client-username-form`: whether the user confirms signing in with the
        /// certificate (`true` by default).
        pub const CONFIRM: &str = "confirm";
        /// `conditional-level-of-authentication`: seconds the level stays valid for later
        /// logins; `0` counts it for the current login only.
        pub const MAX_AGE: &str = "max_age";
        /// `idp-review-profile`: one of the [`update_profile`](super::update_profile) values.
        pub const UPDATE_PROFILE: &str = "update_profile";
        /// `user-session-limits`: the most sessions a user may have in the realm; none or `0`
        /// for no limit.
        pub const USER_REALM_LIMIT: &str = "user_realm_limit";
        /// `user-session-limits`: the most sessions of a user the login's client may take part
        /// in; none or `0` for no limit.
        pub const USER_CLIENT_LIMIT: &str = "user_client_limit";
        /// `user-session-limits`: one of the [`session_limit`](super::session_limit) values.
        pub const BEHAVIOR: &str = "behavior";
        /// `organization`: users with a password or passkey also go to their home provider.
        pub const ROUTE_LOCAL_USERS: &str = "route_local_users";
        /// `organization`: without another destination, the organization's only provider for
        /// logging in.
        pub const ROUTE_SINGLE_PROVIDER: &str = "route_single_provider";
        /// `organization`: the user attribute holding the alias of the user's home provider.
        pub const HOME_PROVIDER_ATTRIBUTE: &str = "home_provider_attribute";
        /// `organization`: usernames and e-mail addresses never sent to a provider.
        pub const EXCLUDED_USERS: &str = "excluded_users";
        /// `organization`: only verified domains tell the organization of an address.
        pub const VERIFIED_DOMAINS_ONLY: &str = "verified_domains_only";
    }

    /// Values of [`config::BEHAVIOR`].
    pub mod session_limit {
        /// A login that would exceed a limit is denied (the default).
        pub const DENY_NEW_SESSION: &str = "deny-new-session";
        /// The oldest sessions end to make room.
        pub const TERMINATE_OLDEST_SESSION: &str = "terminate-oldest-session";
    }

    /// Values of [`config::UPDATE_PROFILE`].
    pub mod update_profile {
        /// The profile is shown every time.
        pub const ALWAYS: &str = "always";
        /// The profile is shown when the user profile finds something missing or invalid.
        pub const MISSING: &str = "missing";
        /// The profile is shown only when the user asks to review it.
        pub const NEVER: &str = "never";
    }

    /// Values of [`config::CHECK_RESULT`].
    /// Parts of a certificate that name the user.
    pub mod x509_mapping {
        pub const SUBJECT_EMAIL: &str = "subject_email";
        pub const SUBJECT_COMMON_NAME: &str = "subject_common_name";
        pub const SAN_EMAIL: &str = "san_email";
        pub const SUBJECT_DN: &str = "subject_dn";
        pub const SERIAL_NUMBER: &str = "serial_number";
        pub const THUMBPRINT: &str = "thumbprint";
    }

    /// Ways a certificate's name finds the user.
    pub mod x509_lookup {
        pub const USERNAME_OR_EMAIL: &str = "username_or_email";
        pub const ATTRIBUTE: &str = "attribute";
    }

    pub mod check_result {
        pub const EXECUTED: &str = "executed";
        pub const NOT_EXECUTED: &str = "not-executed";
    }
}

/// Authentication method reference values (RFC 8176).
pub mod amr {
    pub const FACE: &str = "face";
    pub const FINGERPRINT: &str = "fpt";
    pub const GEOLOCATION: &str = "geo";
    pub const HARDWARE_KEY: &str = "hwk";
    pub const IRIS: &str = "iris";
    pub const KNOWLEDGE_BASED: &str = "kba";
    pub const MULTIPLE_CHANNELS: &str = "mca";
    pub const MULTIPLE_FACTORS: &str = "mfa";
    pub const ONE_TIME_PASSWORD: &str = "otp";
    pub const PIN: &str = "pin";
    pub const PASSWORD: &str = "pwd";
    pub const RISK_BASED: &str = "rba";
    pub const RETINA: &str = "retina";
    pub const SMART_CARD: &str = "sc";
    pub const SMS: &str = "sms";
    pub const SOFTWARE_KEY: &str = "swk";
    pub const TELEPHONE: &str = "tel";
    pub const USER_PRESENCE: &str = "user";
    pub const VOICE: &str = "vbm";
    pub const WINDOWS_INTEGRATED: &str = "wia";
}

/// Aliases (and provider ids) of the built-in required actions.
pub mod required_action {
    pub const TERMS_AND_CONDITIONS: &str = "terms-and-conditions";
    pub const UPDATE_PROFILE: &str = "update-profile";
    pub const VERIFY_EMAIL: &str = "verify-email";
    pub const CONFIGURE_TOTP: &str = "configure-totp";
    pub const UPDATE_PASSWORD: &str = "update-password";
    pub const DELETE_ACCOUNT: &str = "delete-account";
    pub const UPDATE_EMAIL: &str = "update-email";
    pub const WEBAUTHN_REGISTER: &str = "webauthn-register";
    pub const WEBAUTHN_REGISTER_PASSWORDLESS: &str = "webauthn-register-passwordless";
    pub const VERIFY_PROFILE: &str = "verify-profile";
    pub const DELETE_CREDENTIAL: &str = "delete-credential";
    pub const IDP_LINK: &str = "idp-link";
    pub const CONFIGURE_RECOVERY_CODES: &str = "configure-recovery-codes";
    pub const UPDATE_LOCALE: &str = "update-locale";
}

/// Names of credential kinds, e.g. in event details.
pub mod credential_kind {
    pub const PASSKEY: &str = "passkey";
    pub const PASSWORD: &str = "password";
    pub const WEB_AUTHN: &str = "web_authn";
    pub const OTP: &str = "otp";
    pub const RECOVERY_CODES: &str = "recovery_codes";
    pub const PASSWORD_HISTORY: &str = "password_history";
}

/// Credential type names in configuration values.
pub mod credential_type {
    pub const PASSKEY: &str = "passkey";
}

/// Boolean values in string configuration maps.
pub mod config_value {
    pub const TRUE: &str = "true";
    pub const FALSE: &str = "false";
}

/// URL schemes.
pub mod url_scheme {
    pub const HTTP: &str = "http";
    pub const HTTPS: &str = "https";
}

/// Separators inside names and paths.
pub mod separator {
    /// Between an application-initiated action and its parameter (`kc_action=idp-link:corp`).
    pub const ACTION_PARAMETER: char = ':';
    /// Between the segments of a group path; paths also start with it.
    pub const GROUP_PATH: char = '/';
    /// Between the values of a space-delimited parameter such as `scope`.
    pub const SPACE_DELIMITED: &str = " ";
    /// Between local part and domain of an e-mail address.
    pub const EMAIL_DOMAIN: char = '@';
    /// Between client id and role name in a client role reference (`client.role`).
    pub const CLIENT_ROLE: char = '.';
    /// Between the labels of a domain name.
    pub const DOMAIN_LABEL: char = '.';
    /// Before each field of a PHC string (`$<algorithm>$...`).
    pub const PHC_FIELD: &str = "$";
    /// Between a member and its parent in field paths, e.g. `oidc.grantTypes`.
    pub const FIELD: char = '.';
    /// Around the index of a list element in field paths, e.g. `clients[1]`.
    pub const INDEX_OPEN: char = '[';
    pub const INDEX_CLOSE: char = ']';
    /// Around the position of an argument in message templates, e.g. `{0}`.
    pub const PLACEHOLDER_OPEN: char = '{';
    pub const PLACEHOLDER_CLOSE: char = '}';
}

/// Message keys and English templates of the violations every input may have.
pub mod violation {
    /// Own `error-…` keys: Keycloak's keys carry other arguments (the attribute first).
    pub mod key {
        pub const REQUIRED: &str = "error-required";
        pub const EMPTY: &str = "error-empty";
        pub const TOO_SHORT: &str = "error-too-short";
        pub const TOO_LONG: &str = "error-too-long";
        pub const TOO_MANY: &str = "error-too-many";
        pub const OUT_OF_RANGE: &str = "error-out-of-range";
        pub const NOT_POSITIVE: &str = "error-not-positive";
        pub const CHARACTERS: &str = "error-invalid-characters";
        pub const MALFORMED: &str = "error-malformed";
        pub const UNSUPPORTED: &str = "error-unsupported";
        pub const DUPLICATE: &str = "error-duplicate";
        pub const EXISTS: &str = "error-exists";
        pub const IMMUTABLE: &str = "error-immutable";
        pub const RESERVED: &str = "error-reserved";
        pub const TOO_BROAD: &str = "error-too-broad";
        pub const UNKNOWN: &str = "error-unknown";
    }

    /// English messages; `{0}`, `{1}`, … are the arguments.
    pub mod template {
        pub const REQUIRED: &str = "required";
        pub const EMPTY: &str = "must not be empty";
        pub const TOO_SHORT: &str = "must be at least {0} characters long";
        pub const TOO_LONG: &str = "must be at most {0} characters long";
        pub const TOO_MANY: &str = "at most {0} are allowed";
        pub const OUT_OF_RANGE: &str = "must be between {0} and {1}";
        pub const NOT_POSITIVE: &str = "must be positive";
        pub const CHARACTERS: &str = "may only contain {0}";
        pub const MALFORMED: &str = "is malformed: {0}";
        pub const UNSUPPORTED: &str = "not supported";
        pub const DUPLICATE: &str = "appears more than once";
        pub const EXISTS: &str = "already exists";
        pub const IMMUTABLE: &str = "cannot be changed";
        pub const RESERVED: &str = "reserved for the server";
        pub const TOO_BROAD: &str = "reaches too much; narrow it down";
        pub const UNKNOWN: &str = "unknown {0}";
    }
}
