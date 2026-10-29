//! Keycloak's admin paths and parameters, and the native ones they map to.

/// Path segments.
pub(crate) mod segment {
    pub(crate) const ADMIN: &str = "admin";
    pub(crate) const REALMS: &str = "realms";
    /// The native API's version segment, between `admin` and `realms`.
    pub(crate) const NATIVE_VERSION: &str = "v1";
    pub(crate) const USERS: &str = "users";
    pub(crate) const COUNT: &str = "count";
    pub(crate) const RESET_PASSWORD: &str = "reset-password";
    pub(crate) const PASSWORD: &str = "password";
    /// The native import of a hashed password.
    pub(crate) const PASSWORD_HASH: &str = "password-hash";
    pub(crate) const CREDENTIALS: &str = "credentials";
    pub(crate) const GROUPS: &str = "groups";
    pub(crate) const GROUP_BY_PATH: &str = "group-by-path";
    pub(crate) const CHILDREN: &str = "children";
    pub(crate) const MEMBERS: &str = "members";
    pub(crate) const ROLES: &str = "roles";
    pub(crate) const CLIENTS: &str = "clients";
    pub(crate) const COMPOSITES: &str = "composites";
    pub(crate) const REALM: &str = "realm";
    pub(crate) const ROLE_MAPPINGS: &str = "role-mappings";
    /// Keycloak's effective role mappings.
    pub(crate) const COMPOSITE: &str = "composite";
    /// The native effective role mappings.
    pub(crate) const EFFECTIVE: &str = "effective";
    pub(crate) const CLIENT_SECRET: &str = "client-secret";
    /// The native secret rotation.
    pub(crate) const NATIVE_SECRET: &str = "secret";
    pub(crate) const SERVICE_ACCOUNT_USER: &str = "service-account-user";
    pub(crate) const CLIENT_SCOPES: &str = "client-scopes";
    pub(crate) const ADMIN_EVENTS: &str = "admin-events";
    pub(crate) const PROFILE: &str = "profile";
    pub(crate) const SETTINGS: &str = "settings";
    pub(crate) const USER_PROFILE: &str = "user-profile";
    /// The native import of a realm document.
    pub(crate) const REALM_IMPORTS: &str = "realm-imports";
}

/// Members of user profiles, native and Keycloak's (`UPConfig`).
pub(crate) mod profile {
    pub(crate) const ATTRIBUTES: &str = "attributes";
    pub(crate) const GROUPS: &str = "groups";
    pub(crate) const NAME: &str = "name";
    pub(crate) const DISPLAY_NAME: &str = "displayName";
    pub(crate) const GROUP: &str = "group";
    pub(crate) const MULTIVALUED: &str = "multivalued";
    pub(crate) const REQUIRED: &str = "required";
    pub(crate) const PERMISSIONS: &str = "permissions";
    pub(crate) const DEFAULT_VALUE: &str = "defaultValue";
    pub(crate) const VALIDATIONS: &str = "validations";
    pub(crate) const ANNOTATIONS: &str = "annotations";
    pub(crate) const SELECTOR: &str = "selector";
    pub(crate) const SCOPES: &str = "scopes";
    pub(crate) const TYPE: &str = "type";
    pub(crate) const CUSTOM: &str = "custom";
    pub(crate) const VALIDATOR: &str = "validator";
    pub(crate) const CONFIG: &str = "config";
    pub(crate) const MIN: &str = "min";
    pub(crate) const MAX: &str = "max";
    pub(crate) const ERROR_MESSAGE: &str = "errorMessage";
    pub(crate) const KEYCLOAK_ERROR_MESSAGE: &str = "error-message";
    pub(crate) const VALUES: &str = "values";
    pub(crate) const OPTIONS: &str = "options";
    pub(crate) const UNMANAGED_ATTRIBUTES: &str = "unmanagedAttributes";
    pub(crate) const UNMANAGED_ATTRIBUTE_POLICY: &str = "unmanagedAttributePolicy";
    pub(crate) const DISABLED: &str = "disabled";
    pub(crate) const ACCESS: &str = "access";
    pub(crate) const ACCESS_REQUIRED: &str = "required";
    pub(crate) const ACCESS_READ_ONLY: &str = "read_only";
    pub(crate) const READ_ONLY: &str = "readOnly";
    /// The user query parameter that asks for the profile metadata.
    pub(crate) const METADATA_PARAM: &str = "userProfileMetadata";

    /// Keycloak's validator names and the native validation types they stand for.
    pub(crate) const VALIDATORS: [(&str, &str); 11] = [
        ("length", "length"),
        ("pattern", "pattern"),
        ("email", "email"),
        ("uri", "uri"),
        ("integer", "integer"),
        ("double", "double"),
        ("local-date", "local_date"),
        ("options", "options"),
        (
            "person-name-prohibited-characters",
            "person_name_prohibited_characters",
        ),
        (
            "username-prohibited-characters",
            "username_prohibited_characters",
        ),
        (
            "up-username-not-idn-homograph",
            "username_not_idn_homograph",
        ),
    ];

    /// Keycloak's validator config members and the native ones.
    pub(crate) const CONFIG_RENAMES: [(&str, &str); 2] =
        [(KEYCLOAK_ERROR_MESSAGE, ERROR_MESSAGE), (OPTIONS, VALUES)];

    /// How native attributes keep their input hints.
    pub(crate) const INPUT: &str = "input";
    pub(crate) const KIND: &str = "kind";
    pub(crate) const TEXT: &str = "text";
    /// Keycloak's annotation naming the input type.
    pub(crate) const INPUT_TYPE: &str = "inputType";

    /// Keycloak's input types and the native input kinds.
    pub(crate) const INPUT_KINDS: [(&str, &str); 14] = [
        ("text", "text"),
        ("textarea", "textarea"),
        ("select", "select"),
        ("select-radiobuttons", "select_radio_buttons"),
        ("html5-email", "email"),
        ("html5-tel", "tel"),
        ("html5-url", "url"),
        ("html5-number", "number"),
        ("html5-range", "range"),
        ("html5-datetime-local", "date_time_local"),
        ("html5-date", "date"),
        ("html5-month", "month"),
        ("html5-week", "week"),
        ("html5-time", "time"),
    ];

    /// Keycloak's input annotations and the members of the native input they become.
    pub(crate) const INPUT_ANNOTATIONS: [(&str, &str); 4] = [
        ("inputTypePlaceholder", "placeholder"),
        ("inputHelperTextBefore", "helperTextBefore"),
        ("inputHelperTextAfter", "helperTextAfter"),
        ("inputOptionLabels", "optionLabels"),
    ];

    /// The members of a Keycloak attribute the native profile takes as they are.
    pub(crate) const NATIVE_ATTRIBUTE_MEMBERS: [&str; 7] = [
        NAME,
        DISPLAY_NAME,
        GROUP,
        MULTIVALUED,
        REQUIRED,
        PERMISSIONS,
        DEFAULT_VALUE,
    ];

    /// Keycloak's unmanaged attribute policies and the native ones; absent means disabled.
    pub(crate) const POLICIES: [(&str, &str); 3] = [
        ("ENABLED", "enabled"),
        ("ADMIN_VIEW", "admin_view"),
        ("ADMIN_EDIT", "admin_edit"),
    ];
}

/// Members of native clients.
pub(crate) mod client {
    pub(crate) const ID: &str = "id";
    pub(crate) const NAME: &str = "name";
    pub(crate) const DESCRIPTION: &str = "description";
    pub(crate) const ENABLED: &str = "enabled";
    pub(crate) const AUTHENTICATION: &str = "authentication";
    pub(crate) const METHOD: &str = "method";
    pub(crate) const PUBLIC: &str = "none";
    pub(crate) const CLIENT_SECRET: &str = "client_secret";
    pub(crate) const SECRET: &str = "secret";
    pub(crate) const CONSENT_REQUIRED: &str = "consentRequired";
    pub(crate) const FULL_SCOPE_ALLOWED: &str = "fullScopeAllowed";
    pub(crate) const ROOT_URL: &str = "rootUrl";
    pub(crate) const HOME_URL: &str = "homeUrl";
    pub(crate) const CLIENT_SCOPES: &str = "clientScopes";
    pub(crate) const DEFAULT: &str = "default";
    pub(crate) const OPTIONAL: &str = "optional";
    pub(crate) const OIDC: &str = "oidc";
    pub(crate) const GRANT_TYPES: &str = "grantTypes";
    pub(crate) const REDIRECT_URIS: &str = "redirectUris";
    pub(crate) const WEB_ORIGINS: &str = "webOrigins";
    pub(crate) const ACCESS_TOKEN_LIFESPAN: &str = "accessTokenLifespanSeconds";
    pub(crate) const EXCHANGED_REFRESH_TOKENS: &str = "exchangedRefreshTokens";
    pub(crate) const REQUIRE_DPOP: &str = "requireDpop";
    pub(crate) const REQUIRE_CERTIFICATE_BINDING: &str = "requireCertificateBinding";
    pub(crate) const REQUEST_OBJECTS: &str = "requestObjects";
    pub(crate) const AUTHORIZATION_RESPONSE_ALGORITHM: &str = "authorizationResponseAlgorithm";
    pub(crate) const ASSERTION_PROVIDERS: &str = "assertionProviders";
    pub(crate) const REQUIRED: &str = "required";
    pub(crate) const SIGNING_ALGORITHM: &str = "signingAlgorithm";
    pub(crate) const CIBA: &str = "ciba";
    pub(crate) const DELIVERY_MODE: &str = "deliveryMode";
    pub(crate) const NOTIFICATION_ENDPOINT: &str = "notificationEndpoint";
    pub(crate) const POST_LOGOUT_REDIRECTS: &str = "postLogoutRedirects";
    pub(crate) const POST_LOGOUT_REDIRECT_URIS: &str = "postLogoutRedirectUris";
    pub(crate) const ALSO_REDIRECT_URIS: &str = "also_redirect_uris";
    pub(crate) const LISTED: &str = "listed";
    /// Keycloak's `protocol` of OpenID Connect clients.
    pub(crate) const OPENID_CONNECT: &str = "openid-connect";
    /// Keycloak's `protocol` of SAML clients.
    pub(crate) const SAML_PROTOCOL: &str = "saml";
    /// The native member of a SAML client's settings.
    pub(crate) const SAML: &str = "saml";
    /// Why clients of other protocols are refused.
    pub(crate) const OPENID_CONNECT_ONLY: &str =
        "the compatibility profile maps OpenID Connect clients only";
}

/// Members and filters of realms and admin events, native and Keycloak's.
pub(crate) mod event {
    pub(crate) const ID: &str = "id";
    pub(crate) const NAME: &str = "name";
    pub(crate) const DISPLAY_NAME: &str = "displayName";
    pub(crate) const ENABLED: &str = "enabled";
    pub(crate) const TIME: &str = "time";
    pub(crate) const OPERATION: &str = "operation";
    pub(crate) const RESOURCE: &str = "resource";
    pub(crate) const RESOURCE_PATH: &str = "resourcePath";
    pub(crate) const REPRESENTATION: &str = "representation";
    pub(crate) const ERROR: &str = "error";
    pub(crate) const ACTOR: &str = "actor";
    pub(crate) const REALM_ID: &str = "realmId";
    pub(crate) const USER_ID: &str = "userId";
    pub(crate) const IP_ADDRESS: &str = "ipAddress";
    pub(crate) const FROM: &str = "from";
    pub(crate) const TO: &str = "to";
    pub(crate) const OPERATION_TYPES: &str = "operationTypes";
    pub(crate) const RESOURCE_TYPES: &str = "resourceTypes";
    pub(crate) const AUTH_USER: &str = "authUser";
    pub(crate) const DATE_FROM: &str = "dateFrom";
    pub(crate) const DATE_TO: &str = "dateTo";
    pub(crate) const DATE_FORMAT: &str = "%Y-%m-%d";
}

/// Keycloak's client attributes.
pub(crate) mod attribute {
    pub(crate) const ACCESS_TOKEN_LIFESPAN: &str = "access.token.lifespan";
    pub(crate) const DEVICE_GRANT: &str = "oauth2.device.authorization.grant.enabled";
    pub(crate) const TOKEN_EXCHANGE: &str = "standard.token.exchange.enabled";
    pub(crate) const JWT_AUTHORIZATION_GRANT: &str = "oauth2.jwt.authorization.grant.enabled";
    /// The aliases of the identity providers whose assertions the client may exchange,
    /// separated by `LIST_SEPARATOR`.
    pub(crate) const JWT_AUTHORIZATION_GRANT_PROVIDERS: &str = "oauth2.jwt.authorization.grant.idp";
    pub(crate) const CIBA_GRANT: &str = "oidc.ciba.grant.enabled";
    /// `poll` or `ping`, as natively.
    pub(crate) const CIBA_DELIVERY_MODE: &str = "ciba.backchannel.token.delivery.mode";
    pub(crate) const CIBA_NOTIFICATION_ENDPOINT: &str =
        "ciba.backchannel.client.notification.endpoint";
    /// Whether token exchange issues refresh tokens: `NO` or `SAME_SESSION`.
    pub(crate) const EXCHANGED_REFRESH_TOKENS: &str =
        "standard.token.exchange.enableRefreshRequestedTokenType";
    /// Keycloak's values of `EXCHANGED_REFRESH_TOKENS` and the native ones.
    pub(crate) const EXCHANGED_REFRESH_TOKEN_MODES: [(&str, &str); 2] =
        [("NO", "disabled"), ("SAME_SESSION", "same_session")];
    pub(crate) const POST_LOGOUT_REDIRECT_URIS: &str = "post.logout.redirect.uris";
    /// Whether tokens must be bound to a DPoP key: `true` or `false`.
    pub(crate) const DPOP_BOUND_ACCESS_TOKENS: &str = "dpop.bound.access.tokens";
    /// Whether tokens are bound to the TLS client certificate: `true` or `false`.
    pub(crate) const CERTIFICATE_BOUND_ACCESS_TOKENS: &str =
        "tls.client.certificate.bound.access.tokens";
    /// Whether authorization requests come as request objects: `not required`, `request or
    /// request_uri`, `request only` or `request_uri only`.
    pub(crate) const REQUEST_OBJECT_REQUIRED: &str = "request.object.required";
    pub(crate) const NOT_REQUIRED: &str = "not required";
    /// What `REQUEST_OBJECT_REQUIRED` says for clients that require request objects.
    pub(crate) const REQUEST_OR_REQUEST_URI: &str = "request or request_uri";
    /// The algorithm request objects are signed with, `any` or `none`.
    pub(crate) const REQUEST_OBJECT_SIGNATURE_ALG: &str = "request.object.signature.alg";
    /// The algorithm JWT-secured authorization responses are signed with.
    pub(crate) const AUTHORIZATION_SIGNED_RESPONSE_ALG: &str = "authorization.signed.response.alg";
    pub(crate) const ANY_ALGORITHM: &str = "any";
    pub(crate) const NO_ALGORITHM: &str = "none";
    /// In `post.logout.redirect.uris`: the redirect URIs count too.
    pub(crate) const SAME_AS_REDIRECT_URIS: &str = "+";
    pub(crate) const LIST_SEPARATOR: &str = "##";
    pub(crate) const TRUE: &str = "true";
    pub(crate) const FALSE: &str = "false";
}

/// Keycloak's realm export, as far as an import reads it.
pub(crate) mod import {
    /// Clients of every Keycloak realm that have no counterpart here: they, their roles and
    /// references to them are left out.
    pub(crate) const KEYCLOAK_ONLY_CLIENTS: [&str; 4] = [
        "account",
        "account-console",
        "broker",
        "security-admin-console",
    ];
    /// `sslRequired` for every request.
    pub(crate) const TLS_ALL: &str = "all";
    /// Client scope attributes.
    pub(crate) const INCLUDE_IN_TOKEN_SCOPE: &str = "include.in.token.scope";
    pub(crate) const DISPLAY_ON_CONSENT_SCREEN: &str = "display.on.consent.screen";
    pub(crate) const CONSENT_SCREEN_TEXT: &str = "consent.screen.text";
    /// What a parameterized scope's argument names.
    pub(crate) const PARAMETERIZED_SCOPE_TYPE: &str = "parameterized.scope.type";
    pub(crate) const USER_DELEGATION_TYPE: &str = "user-delegation";
    pub(crate) const CLIENT_DELEGATION_TYPE: &str = "client-delegation";
    /// The native import's strategy for entities the new realm holds already (the blueprint's).
    pub(crate) const STRATEGY: &str = "strategy";
    pub(crate) const SKIP: &str = "skip";
}

/// Route captures.
pub(crate) mod capture {
    pub(crate) const REALM: &str = "{realm}";
    pub(crate) const USER: &str = "{user}";
    pub(crate) const GROUP: &str = "{group}";
    pub(crate) const CLIENT: &str = "{client}";
    pub(crate) const ROLE_NAME: &str = "{role}";
    /// A second client in the same path (composites of another client).
    pub(crate) const OTHER_CLIENT: &str = "{other}";
    /// The rest of the path, slashes included.
    pub(crate) const PATH: &str = "{*path}";
}

/// Query parameters.
pub(crate) mod param {
    pub(crate) const REALM: &str = "realm";
    pub(crate) const USER: &str = "user";
    pub(crate) const GROUP: &str = "group";
    pub(crate) const CLIENT: &str = "client";
    pub(crate) const ROLE_NAME: &str = "role";
    pub(crate) const OTHER_CLIENT: &str = "other";
    pub(crate) const PATH: &str = "path";
    pub(crate) const SEARCH: &str = "search";
    /// The OAuth `client_id` member of a native client.
    pub(crate) const CLIENT_ID: &str = "clientId";
    pub(crate) const FIRST: &str = "first";
    pub(crate) const MAX: &str = "max";
    /// Continues a native keyset listing.
    pub(crate) const CURSOR: &str = "cursor";
    /// Native filters with the same name and meaning in both APIs.
    pub(crate) const USER_FILTERS: [&str; 9] = [
        "search",
        "username",
        "email",
        "firstName",
        "lastName",
        "exact",
        "enabled",
        "emailVerified",
        "q",
    ];
}

/// Members of the native API's problem answers.
pub(crate) mod problem {
    pub(crate) const ERRORS: &str = "errors";
    pub(crate) const CODE: &str = "code";
    pub(crate) const MESSAGE: &str = "message";
    pub(crate) const DETAIL: &str = "detail";
}

/// Keycloak's credential types.
pub(crate) mod credential_type {
    use kc_model::CredentialKind;

    pub(crate) const PASSWORD: &str = "password";
    const OTP: &str = "otp";
    const WEBAUTHN: &str = "webauthn";
    const PASSKEY: &str = "webauthn-passwordless";
    const RECOVERY_CODES: &str = "recovery-authn-codes";
    const PASSWORD_HISTORY: &str = "password-history";

    /// Keycloak's type of a credential of `kind`.
    pub(crate) const fn of(kind: CredentialKind) -> &'static str {
        match kind {
            CredentialKind::Password => PASSWORD,
            CredentialKind::Otp => OTP,
            CredentialKind::WebAuthn => WEBAUTHN,
            CredentialKind::Passkey => PASSKEY,
            CredentialKind::RecoveryCodes => RECOVERY_CODES,
            CredentialKind::PasswordHistory => PASSWORD_HISTORY,
        }
    }
}

pub(crate) const SEPARATOR: &str = "/";
pub(crate) const QUERY_START: &str = "?";

/// Rows Keycloak returns when a user query names no `max`.
pub(crate) const DEFAULT_MAX_RESULTS: u32 = 100;

/// Rows the native API returns per page; Keycloak clients ask for everything at once.
pub(crate) const NATIVE_PAGE_SIZE: u32 = 1_000;

/// Upper bound of a native response body.
pub(crate) const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
