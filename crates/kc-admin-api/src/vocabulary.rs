//! Paths, parameters, JSON field names, limits and media types of the admin API.

/// Route segments.
pub mod segment {
    pub const ADMIN: &str = "admin";
    pub const VERSION: &str = "v1";
    pub const REALMS: &str = "realms";
    pub const SETTINGS: &str = "settings";
    pub const CLIENTS: &str = "clients";
    pub const SAML_METADATA: &str = "saml-metadata";
    pub const SECRET: &str = "secret";
    pub const CLIENT_SCOPES: &str = "client-scopes";
    pub const PROTOCOL_MAPPERS: &str = "protocol-mappers";
    pub const SCOPE_MAPPINGS: &str = "scope-mappings";
    pub const REALM_IMPORTS: &str = "realm-imports";
    pub const TENANT_IMPORTS: &str = "tenant-imports";
    pub const TENANTS: &str = "tenants";
    pub const CLIENT_INITIAL_ACCESS: &str = "client-initial-access";
    pub const QUERY: &str = "query";
    pub const IMPORTS: &str = "imports";
    pub const DOCUMENT: &str = "document";
    pub const ROLES: &str = "roles";
    pub const COMPOSITES: &str = "composites";
    pub const SUPERVISED: &str = "supervised";
    pub const GROUPS: &str = "groups";
    pub const CHILDREN: &str = "children";
    pub const MEMBERS: &str = "members";
    pub const ROLE_MAPPINGS: &str = "role-mappings";
    pub const EFFECTIVE: &str = "effective";
    pub const USERS: &str = "users";
    pub const COUNT: &str = "count";
    pub const PASSWORD: &str = "password";
    pub const PASSWORD_HASH: &str = "password-hash";
    pub const EVENTS: &str = "events";
    pub const CREDENTIALS: &str = "credentials";
    pub const LABEL: &str = "label";
    pub const LOGIN_FAILURES: &str = "login-failures";
    pub const SESSIONS: &str = "sessions";
    pub const CONSENTS: &str = "consents";
    pub const KEYS: &str = "keys";
    pub const ROTATIONS: &str = "rotations";
    pub const AUTHENTICATION: &str = "authentication";
    pub const FLOWS: &str = "flows";
    pub const COPIES: &str = "copies";
    pub const BINDINGS: &str = "bindings";
    pub const REQUIRED_ACTIONS: &str = "required-actions";
    pub const PROVIDERS: &str = "providers";
    pub const ORGANIZATIONS: &str = "organizations";
    pub const ADMINISTRATION: &str = "administration";
    pub const INVITATIONS: &str = "invitations";
    pub const RESENDS: &str = "resends";
    /// Below a user: e-mails asking them to complete required actions.
    pub const EXECUTE_ACTIONS_EMAILS: &str = "execute-actions-emails";
    /// Below a user: e-mails asking them to verify their address.
    pub const VERIFICATION_EMAILS: &str = "verification-emails";
    /// Test e-mails through the realm's mail settings.
    pub const EMAIL_TESTS: &str = "email-tests";
    pub const PROFILE: &str = "profile";
    pub const SERVICE_ACCOUNT_USER: &str = "service-account-user";
    pub const GROUP_BY_PATH: &str = "group-by-path";
    pub const ADMIN_EVENTS: &str = "admin-events";
    pub const VALIDATE: &str = "validate";
    pub const POLICIES: &str = "policies";
    pub const PERMISSIONS: &str = "permissions";
    pub const LOCALIZATION: &str = "localization";
    pub const SERVER_INFO: &str = "server-info";
    pub const IDENTITY_PROVIDERS: &str = "identity-providers";
    pub const MAPPERS: &str = "mappers";
    pub const FEDERATED_IDENTITIES: &str = "federated-identities";
    pub const USER_FEDERATION: &str = "user-federation";
    /// Below a federation provider: checks that the provider can be reached.
    pub const CHECKS: &str = "checks";
    /// Below a federation provider: imports and refreshes of its users.
    pub const SYNCS: &str = "syncs";
    /// Below a federation provider: making its users local ones.
    pub const UNLINKS: &str = "unlinks";
}

/// JSON members of user federation providers and their mappers named in field errors.
pub mod federation {
    pub const NAME: &str = "name";
    pub const CONNECTION: &str = "connection";
    pub const BIND: &str = "bind";
    pub const PASSWORD: &str = "password";
    pub const USERS: &str = "users";
    pub const OBJECT_CLASSES: &str = "objectClasses";
    pub const ADMIN_ROLES: &str = "adminRoles";
    pub const MAPPER: &str = "mapper";
    pub const ROLE: &str = "role";
    pub const GROUP: &str = "group";
}

/// Realm setting groups, below [`segment::SETTINGS`].
pub mod settings {
    pub const LOGIN: &str = "login";
    pub const SESSIONS: &str = "sessions";
    pub const TOKENS: &str = "tokens";
    pub const BRUTE_FORCE: &str = "brute-force";
    pub const PASSWORD_POLICY: &str = "password-policy";
    pub const OTP_POLICY: &str = "otp-policy";
    pub const EVENTS: &str = "events";
    pub const ACR_LEVELS: &str = "acr-levels";
    pub const USER_PROFILE: &str = "user-profile";
    pub const DEFAULT_CLIENT_SCOPES: &str = "default-client-scopes";
    pub const DEFAULT_GROUPS: &str = "default-groups";
    pub const EMAIL: &str = "email";
    pub const ACCOUNT: &str = "account";
    pub const LOCALES: &str = "locales";
    pub const SECURITY_HEADERS: &str = "security-headers";
    pub const WEBAUTHN: &str = "webauthn";
    pub const OAUTH: &str = "oauth";
    pub const CLIENT_REGISTRATION: &str = "client-registration";
    pub const CLIENT_POLICIES: &str = "client-policies";
}

/// Path parameters read by name; the others are fields of the path structs capturing them.
pub mod param {
    pub const REALM: &str = "realm";
    pub const ORGANIZATION: &str = "organization";
    pub const USER: &str = "user";
    pub const GROUP: &str = "group";
    pub const CLIENT: &str = "client";
}

/// Route captures.
pub mod capture {
    pub const REALM: &str = "{realm}";
    pub const CLIENT: &str = "{client}";
    pub const SCOPE: &str = "{scope}";
    pub const ROLE: &str = "{role}";
    pub const COMPOSITE: &str = "{composite}";
    pub const SUPERVISED: &str = "{supervised}";
    pub const LOCALE: &str = "{locale}";
    pub const IDENTITY_PROVIDER: &str = "{identityProvider}";
    pub const IDENTITY_PROVIDER_MAPPER: &str = "{identityProviderMapper}";
    pub const FEDERATION_PROVIDER: &str = "{federationProvider}";
    pub const FEDERATION_MAPPER: &str = "{federationMapper}";
    /// An identity provider by alias.
    pub const ALIAS: &str = "{alias}";
    pub const MESSAGE: &str = "{message}";
    pub const GROUP: &str = "{group}";
    pub const USER: &str = "{user}";
    pub const CREDENTIAL: &str = "{credential}";
    pub const MAPPER: &str = "{mapper}";
    pub const SESSION: &str = "{session}";
    pub const KEY: &str = "{key}";
    pub const FLOW: &str = "{flow}";
    pub const ACTION: &str = "{action}";
    pub const ORGANIZATION: &str = "{organization}";
    pub const INVITATION: &str = "{invitation}";
    pub const ACCESS: &str = "{access}";
    pub const POLICY: &str = "{policy}";
    pub const PERMISSION: &str = "{permission}";
    /// A tenant managed by operators; `{tenant}` addresses the request's own tenant.
    pub const MANAGED_TENANT: &str = "{managedTenant}";
    /// The rest of the path, slashes included.
    pub const PATH: &str = "{*path}";
}

/// JSON members named in field errors.
pub mod field {
    pub const TEXTS: &str = "texts";
    pub const ACTIONS: &str = "actions";
    pub const TEXT: &str = "text";
    pub const CONFIG: &str = "config";
    pub const ISSUER: &str = "issuer";
    pub const PRESET: &str = "preset";
    pub const PRIVATE_KEY: &str = "privateKey";
    pub const PARAMETERS: &str = "parameters";
    pub const PROVIDER_SECRET: &str = "secret";
    pub const CLOCK_SKEW_SECONDS: &str = "clockSkewSeconds";
    pub const ASSERTION_GRANTS: &str = "assertionGrants";
    pub const MAX_LIFETIME_SECONDS: &str = "maxLifetimeSeconds";
    pub const FIRST_BROKER_LOGIN_FLOW: &str = "firstBrokerLoginFlow";
    pub const USER_ID: &str = "userId";
    pub const POST_BROKER_LOGIN_FLOW: &str = "postBrokerLoginFlow";
    pub const NAME: &str = "name";
    pub const CLIENT_SCOPES: &str = "clientScopes";
    pub const GROUPS: &str = "groups";
    /// The first administrator of a new tenant.
    pub const ADMIN: &str = "admin";
    pub const CURSOR: &str = "cursor";
    pub const ROLE: &str = "role";
    pub const GROUP: &str = "group";
    pub const ORGANIZATION: &str = "organization";
    pub const ORIGIN: &str = "origin";
    pub const COMPONENT: &str = "component";
    pub const EXPIRES_IN_SECONDS: &str = "expiresInSeconds";
    pub const CLIENT_ID: &str = "clientId";
    pub const OIDC: &str = "oidc";
    pub const SAML: &str = "saml";
    /// Why a client with both `oidc` and `saml` settings is refused.
    pub const ONE_PROTOCOL: &str = "a client speaks either OpenID Connect or SAML";
    pub const REQUESTS: &str = "requests";
    pub const CERTIFICATES: &str = "certificates";
    pub const ENCRYPTION: &str = "encryption";
    pub const CERTIFICATE: &str = "certificate";
    pub const ASSERTION_LIFESPAN: &str = "assertionLifespanSeconds";
    pub const IDP_INITIATED: &str = "idpInitiated";
    pub const ENTITY_ID: &str = "entityId";
    pub const PRINCIPAL: &str = "principal";
    pub const GRANT_TYPES: &str = "grantTypes";
    pub const AUTHENTICATION: &str = "authentication";
    pub const JWKS: &str = "jwks";
    pub const USERNAME: &str = "username";
    pub const EMAIL: &str = "email";
    pub const FIRST_NAME: &str = "firstName";
    pub const LAST_NAME: &str = "lastName";
    pub const ATTRIBUTES: &str = "attributes";
    /// The group of a user profile attribute.
    pub const ATTRIBUTE_GROUP: &str = "group";
    pub const VALIDATIONS: &str = "validations";
    /// How forms ask for a user profile attribute.
    pub const INPUT: &str = "input";
    pub const MULTIVALUED: &str = "multivalued";
    pub const DEFAULT_VALUE: &str = "defaultValue";
    pub const EMAIL_VERIFIED: &str = "emailVerified";
    pub const REQUIRED_ACTIONS: &str = "requiredActions";
    pub const PARENT_ID: &str = "parentId";
    pub const PASSWORD: &str = "password";
    pub const HASH: &str = "hash";
    pub const LABEL: &str = "label";
    pub const PATTERN: &str = "pattern";
    pub const MAX_LENGTH: &str = "maxLength";
    pub const MAX: &str = "max";
    pub const GRACE_PERIOD: &str = "gracePeriodSeconds";
    pub const IDLE: &str = "idleSeconds";
    pub const MAX_LIFESPAN: &str = "maxLifespanSeconds";
    pub const SSO: &str = "sso";
    pub const REMEMBER_ME: &str = "rememberMe";
    pub const OFFLINE: &str = "offline";
    pub const CLIENT: &str = "client";
    pub const CLIENT_OFFLINE: &str = "clientOffline";
    pub const ACCESS_TOKEN_LIFESPAN: &str = "accessTokenLifespanSeconds";
    pub const AUTHORIZATION_CODE_LIFESPAN: &str = "authorizationCodeLifespanSeconds";
    pub const LOGIN_TIMEOUT: &str = "loginTimeoutSeconds";
    pub const USER_ACTION_TIMEOUT: &str = "userActionTimeoutSeconds";
    pub const ACTION_TOKENS: &str = "actionTokens";
    pub const ADMIN_ISSUED: &str = "adminIssuedSeconds";
    pub const USER_ISSUED: &str = "userIssuedSeconds";
    pub const PER_ACTION: &str = "perActionSeconds";
    pub const EXPIRE_AFTER: &str = "expireAfterSeconds";
    pub const DIGITS: &str = "digits";
    pub const KIND: &str = "kind";
    pub const PERIOD: &str = "periodSeconds";
    pub const LOGIN_EVENTS: &str = "loginEvents";
    pub const ADMIN_EVENTS: &str = "adminEvents";
    pub const EXPIRATION: &str = "expirationSeconds";
    pub const SMTP: &str = "smtp";
    pub const HOST: &str = "host";
    pub const PORT: &str = "port";
    pub const AUTH: &str = "auth";
    pub const CLIENT_SECRET: &str = "clientSecret";
    pub const REAUTHENTICATION: &str = "reauthenticationSeconds";
    pub const LEVEL: &str = "level";
    pub const STEPS: &str = "steps";
    pub const PROVIDER: &str = "provider";
    pub const FORM: &str = "form";
    pub const BROWSER: &str = "browser";
    pub const REGISTRATION: &str = "registration";
    pub const RESET_CREDENTIALS: &str = "resetCredentials";
    pub const CLIENT_AUTHENTICATION: &str = "clientAuthentication";
    pub const FIRST_BROKER_LOGIN: &str = "firstBrokerLogin";
    pub const DEFAULT_ACTION: &str = "defaultAction";
    pub const MAPPING_ROLE: &str = "mapping.role";
    pub const MAPPING_CLIENT: &str = "mapping.client";
    pub const MAPPING_NOTE: &str = "mapping.note";
    pub const MAPPING_ATTRIBUTE_NAME: &str = "mapping.attribute.name";
    pub const MAPPER_TARGETS: &str = "targets";
    pub const MAPPING_VALUE_NOTE: &str = "mapping.value.note";
    /// Why a mapper's targets are refused.
    pub const SAML_TARGETS: &str =
        "SAML attributes target saml_assertion alone, and claims every target but it";
    pub const MAPPING_AUDIENCE: &str = "mapping.audience";
    pub const ALIAS: &str = "alias";
    pub const DOMAINS: &str = "domains";
    pub const IDENTITY_PROVIDERS: &str = "identityProviders";
    pub const IDENTITY_PROVIDER: &str = "identityProvider";
    pub const AUTO_REDIRECT: &str = "autoRedirect";
    pub const REDIRECT_URI: &str = "redirectUri";
    pub const DEFAULT_LOCALE: &str = "defaultLocale";
    pub const CONTENT_SECURITY_POLICY: &str = "contentSecurityPolicy";
    pub const CONTENT_SECURITY_POLICY_REPORT_ONLY: &str = "contentSecurityPolicyReportOnly";
    pub const STRICT_TRANSPORT_SECURITY: &str = "strictTransportSecurity";
    pub const X_FRAME_OPTIONS: &str = "xFrameOptions";
    pub const X_CONTENT_TYPE_OPTIONS: &str = "xContentTypeOptions";
    pub const X_ROBOTS_TAG: &str = "xRobotsTag";
    pub const REFERRER_POLICY: &str = "referrerPolicy";
    pub const CIBA: &str = "ciba";
    pub const PAR: &str = "par";
    pub const DEVICE: &str = "device";
    pub const REQUEST_URI_LIFESPAN: &str = "requestUriLifespanSeconds";
    pub const CODE_LIFESPAN: &str = "codeLifespanSeconds";
    pub const SECOND_FACTOR: &str = "secondFactor";
    pub const PASSWORDLESS: &str = "passwordless";
    pub const RELYING_PARTY_NAME: &str = "relyingPartyName";
    pub const ALGORITHMS: &str = "algorithms";
    pub const TIMEOUT: &str = "timeoutSeconds";
    pub const EXTRA_ORIGINS: &str = "extraOrigins";
    pub const ANONYMOUS: &str = "anonymous";
    pub const AUTHENTICATED: &str = "authenticated";
    pub const HOSTS: &str = "hosts";
    pub const LIMIT: &str = "limit";
    pub const SCOPES: &str = "scopes";
    pub const PROFILES: &str = "profiles";
    pub const EXECUTORS: &str = "executors";
    pub const SECRET_LIFESPAN: &str = "lifespanSeconds";
    pub const RENEWAL_WINDOW: &str = "renewalWindowSeconds";
    pub const IDENTITY: &str = "identity";
    /// Why a certificate subject is refused.
    pub const SUBJECT_DN_SYNTAX: &str = "not an RFC 4514 distinguished name";
    pub const POLICIES: &str = "policies";
    pub const CONDITIONS: &str = "conditions";
    /// Why a policy's profile is refused.
    pub const UNKNOWN_PROFILE: &str = "neither the realm nor the built-in profiles have this name";
}

/// What the admin API's OpenAPI document says of itself and its operations.
pub mod openapi {
    pub const TITLE: &str = "keycloak-rs admin API";
    pub const API_VERSION: &str = "v1";
    /// The `realm-management` roles an operation needs.
    pub const REQUIRED_ROLES: &str = "x-required-roles";
    /// Whose tokens reach an operation.
    pub const ADDRESSING: &str = "x-addressing";
}

/// OpenAPI tags grouping the operations of the admin API.
pub mod tag {
    pub const REALMS: &str = "realms";
    pub const SETTINGS: &str = "realm settings";
    pub const CLIENTS: &str = "clients";
    pub const CLIENT_SCOPES: &str = "client scopes";
    pub const REALM_ROLES: &str = "realm roles";
    pub const CLIENT_ROLES: &str = "client roles";
    pub const USERS: &str = "users";
    pub const CREDENTIALS: &str = "credentials";
    pub const SESSIONS: &str = "sessions and consents";
    pub const GROUPS: &str = "groups";
    pub const EVENTS: &str = "events";
    pub const KEYS: &str = "keys";
    pub const AUTHENTICATION: &str = "authentication";
    pub const ORGANIZATIONS: &str = "organizations";
    pub const TENANTS: &str = "tenants";
    pub const PERMISSIONS: &str = "fine-grained permissions";
    pub const LOCALIZATION: &str = "localization";
    pub const IDENTITY_PROVIDERS: &str = "identity providers";
    pub const USER_FEDERATION: &str = "user federation";
}

/// JSON members of policies and admin permissions named in field errors.
pub mod authz {
    pub const RULE: &str = "rule";
    pub const GRANT: &str = "grant";
    pub const POLICIES: &str = "policies";
    pub const TARGETS: &str = "targets";
    pub const ACCESS: &str = "access";
    pub const USERS: &str = "users";
    pub const CLIENTS: &str = "clients";
    pub const ROLES: &str = "roles";
    pub const GROUPS: &str = "groups";
    pub const ORGANIZATIONS: &str = "organizations";
    pub const TIME: &str = "time";
    pub const AGGREGATE: &str = "aggregate";
    pub const YEARS: &str = "years";
    pub const MONTHS: &str = "months";
    pub const DAYS_OF_MONTH: &str = "daysOfMonth";
    pub const HOURS: &str = "hours";
    pub const MINUTES: &str = "minutes";
}

/// Message keys and English templates of the admin API's own violations.
pub mod violation {
    /// Keycloak's keys where it refuses the same way, otherwise `error-…` keys.
    pub mod key {
        pub const BUILT_IN: &str = "error-built-in";
        pub const SYSTEM_TENANT: &str = "error-system-tenant";
        pub const ADMIN_REALM: &str = "error-admin-realm";
        pub const LAST_SIGNER: &str = "error-last-signer";
        pub const SERVICE_ACCOUNT: &str = "error-service-account";
        pub const FEDERATED_PASSWORD: &str = "error-federated-password";
        pub const ORGANIZATIONS_DISABLED: &str = "error-organizations-disabled";
        pub const ORGANIZATION_DISABLED: &str = "error-organization-disabled";
        pub const UNDELIVERABLE: &str = "error-undeliverable";
        pub const ALREADY_MEMBER: &str = "error-already-member";
        pub const PENDING_INVITATION: &str = "error-pending-invitation";
        pub const CLIENT_GONE: &str = "error-client-gone";
        pub const UNREGISTERED_REDIRECT: &str = "error-unregistered-redirect";
        pub const AMBIGUOUS_REDIRECT: &str = "error-ambiguous-redirect";
        pub const UNLINKED_PROVIDER: &str = "error-unlinked-provider";
        pub const REDIRECT_WITHOUT_PROVIDER: &str = "error-redirect-without-provider";
        pub const NO_EMAIL: &str = "error-no-email";
        pub const DEFAULT_DISABLED: &str = "error-default-disabled";
        pub const CLIENT_FLOW: &str = "error-client-flow";
        pub const WRONG_KIND: &str = "error-wrong-flow-kind";
        pub const UNKNOWN_PROVIDER: &str = "error-unknown-provider";
        pub const FORM_AS_STEP: &str = "error-form-as-step";
        pub const CONDITION_OUTSIDE: &str = "error-condition-outside";
        pub const FORM_ACTION_OUTSIDE: &str = "error-form-action-outside";
        pub const NOT_A_FORM_ACTION: &str = "error-not-a-form-action";
        pub const NOT_A_FORM: &str = "error-not-a-form";
        pub const HISTORY_NOT_ADDRESSABLE: &str = "error-history-not-addressable";
        pub const SECRET_REQUIRED: &str = "error-secret-required";
        pub const ONE_KEY_SOURCE: &str = "error-one-key-source";
        pub const NO_SERVICE_ACCOUNT: &str = "error-no-service-account";
        pub const NOT_A_REALM_GROUP: &str = "error-not-a-realm-group";
        pub const UNKNOWN_ATTRIBUTE_GROUP: &str = "error-unknown-attribute-group";
        pub const INPUT_WITHOUT_OPTIONS: &str = "error-input-without-options";
        pub const UNKNOWN_OPTION_LABEL: &str = "error-unknown-option-label";
        pub const INVERTED_BOUNDS: &str = "error-inverted-bounds";
        pub const MULTIVALUED_IDENTITY: &str = "error-multivalued-identity";
        pub const CLIENT_POLICY: &str = "error-client-policy";
        pub const DEFAULT_FOR_ROOT_ATTRIBUTE: &str = "error-default-for-root-attribute";
        pub const INVALID_DEFAULT_VALUE: &str = "error-invalid-default-value";
        pub const BELOW_MIN_LENGTH: &str = "error-below-min-length";
        pub const TOO_LONG_LIFESPAN: &str = "error-too-long-lifespan";
        pub const NOT_A_CURSOR: &str = "error-not-a-cursor";
        pub const OUTDATED: &str = "error-outdated";
        pub const NOT_AN_ENTITY_TAG: &str = "error-not-an-entity-tag";
        pub const POLICY_CYCLE: &str = "error-policy-cycle";
        pub const POLICY_IN_USE: &str = "error-policy-in-use";
        pub const ADMIN_ROLE_NOT_HELD: &str = "error-admin-role-not-held";
        pub const SUPERIOR: &str = "error-superior";
        pub const ROLE_NOT_SUPERVISED: &str = "error-role-not-supervised";
        pub const UNSUPERVISED: &str = "error-unsupervised";
        pub const REVERSED_INTERVAL: &str = "error-reversed-interval";
        pub const MISSING_PASSWORD: &str = "missingPasswordMessage";
        pub const UNSUPPORTED_PASSWORD_HASH: &str = "unsupportedPasswordHashMessage";
        pub const MISSING_CREDENTIAL_LABEL: &str = "missingCredentialLabel";
        pub const CREDENTIAL_LABEL_TOO_LONG: &str = "credentialLabelTooLongMessage";
        pub const DANGLING_REFERENCE: &str = "error-dangling-reference";
        pub const PLAINTEXT_CREDENTIALS: &str = "error-plaintext-credentials";
        pub const UNMAPPED_ACR: &str = "error-unmapped-acr";
    }

    /// English messages; `{0}`, `{1}`, … are the arguments.
    pub mod template {
        pub const BUILT_IN: &str = "built-in entities cannot be deleted or renamed";
        pub const SYSTEM_TENANT: &str = "the system tenant cannot be suspended or deleted";
        pub const ADMIN_REALM: &str = "the tenant's admin realm cannot be deleted";
        pub const LAST_SIGNER: &str = "the realm would have no active key left for {0}";
        pub const SERVICE_ACCOUNT: &str = "service accounts cannot do this";
        pub const FEDERATED_PASSWORD: &str =
            "the user's password belongs to their user federation provider";
        pub const ORGANIZATIONS_DISABLED: &str = "organizations are disabled in this realm";
        pub const ORGANIZATION_DISABLED: &str = "the organization is disabled";
        pub const UNDELIVERABLE: &str = "e-mails cannot be sent in this realm";
        pub const ALREADY_MEMBER: &str = "the address belongs to a member already";
        pub const PENDING_INVITATION: &str =
            "the address has a pending invitation; resend it instead";
        pub const CLIENT_GONE: &str = "the invitation's client no longer exists";
        pub const UNREGISTERED_REDIRECT: &str = "not a redirect URI of the client";
        pub const AMBIGUOUS_REDIRECT: &str =
            "needed: the client has no single redirect URI the organization uses";
        pub const UNLINKED_PROVIDER: &str = "not an identity provider of the organization";
        pub const REDIRECT_WITHOUT_PROVIDER: &str = "redirecting needs an identity provider";
        pub const NO_EMAIL: &str = "requires an e-mail address";
        pub const DEFAULT_DISABLED: &str = "a disabled required action cannot be a default action";
        pub const CLIENT_FLOW: &str = "client authentication flows cannot be bound here";
        pub const WRONG_KIND: &str = "the flow is of another kind";
        pub const UNKNOWN_PROVIDER: &str = "no authenticator is registered under this id";
        pub const FORM_AS_STEP: &str = "forms belong to form flows, not to steps";
        pub const CONDITION_OUTSIDE: &str = "conditions belong to conditional sub-flows";
        pub const FORM_ACTION_OUTSIDE: &str = "form actions belong to forms";
        pub const NOT_A_FORM_ACTION: &str = "only form actions can be steps of a form";
        pub const NOT_A_FORM: &str = "not a form";
        pub const HISTORY_NOT_ADDRESSABLE: &str = "password history cannot be addressed";
        pub const SECRET_REQUIRED: &str =
            "a client switching to secret authentication needs a secret";
        pub const ONE_KEY_SOURCE: &str = "exactly one of jwksUri and jwks is needed";
        pub const NO_SERVICE_ACCOUNT: &str = "the client does not use the client credentials grant";
        pub const NOT_A_REALM_GROUP: &str = "not a group of the realm";
        pub const UNKNOWN_ATTRIBUTE_GROUP: &str = "unknown attribute group";
        pub const INPUT_WITHOUT_OPTIONS: &str =
            "this input offers the values of an options validation, which is missing";
        pub const UNKNOWN_OPTION_LABEL: &str =
            "labels a value the options validation does not offer";
        pub const INVERTED_BOUNDS: &str = "the minimum lies above the maximum";
        pub const MULTIVALUED_IDENTITY: &str = "username and email take one value";
        pub const CLIENT_POLICY: &str = "a client policy refuses the client: {0}";
        pub const DEFAULT_FOR_ROOT_ATTRIBUTE: &str =
            "username, email, first and last name take no default value";
        pub const INVALID_DEFAULT_VALUE: &str =
            "the attribute's validations refuse the default value";
        pub const BELOW_MIN_LENGTH: &str = "must not be below the minimum length";
        pub const TOO_LONG_LIFESPAN: &str = "exceeds the longest allowed time";
        pub const NOT_A_CURSOR: &str = "not a cursor of this listing";
        pub const OUTDATED: &str = "the resource changed since it was read; read it again";
        pub const NOT_AN_ENTITY_TAG: &str = "expected * or quoted entity tags";
        pub const POLICY_CYCLE: &str = "an aggregate cannot contain itself";
        pub const POLICY_IN_USE: &str = "an aggregate or an admin permission names the policy";
        pub const ADMIN_ROLE_NOT_HELD: &str =
            "only realm admins and admins holding them may hand out admin roles";
        pub const SUPERIOR: &str = "the user holds admin roles the actor does not hold";
        pub const ROLE_NOT_SUPERVISED: &str =
            "admins acting through permissions hand out only roles they supervise";
        pub const UNSUPERVISED: &str = "the user holds roles the actor does not supervise";
        pub const REVERSED_INTERVAL: &str = "the first value must not come after the last";
        pub const MISSING_PASSWORD: &str = "a password is required";
        pub const UNSUPPORTED_PASSWORD_HASH: &str = "no verifier takes this password hash";
        pub const MISSING_CREDENTIAL_LABEL: &str = "a label is required";
        pub const CREDENTIAL_LABEL_TOO_LONG: &str = "the label must be at most {0} characters long";
        pub const DANGLING_REFERENCE: &str = "{0} refers to a role or client that no longer exists";
        pub const PLAINTEXT_CREDENTIALS: &str = "credentials need an encrypted connection";
        pub const UNMAPPED_ACR: &str = "the realm maps no level to this acr value";
    }
}

/// Members of realm documents named in field errors.
pub mod document {
    pub const REALM: &str = "realm";
    pub const CLIENT_SCOPES: &str = "clientScopes";
    pub const ROLES: &str = "roles";
    pub const CLIENTS: &str = "clients";
    pub const GROUPS: &str = "groups";
    pub const USERS: &str = "users";
    pub const SUB_GROUPS: &str = "subGroups";
    pub const NAME: &str = "name";
    pub const CLIENT_ID: &str = "clientId";
    pub const USERNAME: &str = "username";
    pub const PROTOCOL_MAPPERS: &str = "protocolMappers";
    pub const SCOPE_MAPPINGS: &str = "scopeMappings";
    pub const COMPOSITES: &str = "composites";
    pub const SUPERVISES: &str = "supervises";
    pub const SERVICE_ACCOUNT_ROLES: &str = "serviceAccountRoles";
    pub const PASSWORD: &str = "password";
    pub const HASH: &str = "hash";
    pub const VALUE: &str = "value";
    pub const AUTHENTICATION: &str = "authentication";
    pub const SECRET: &str = "secret";
    pub const POLICIES: &str = "policies";
    pub const PERMISSIONS: &str = "permissions";
    pub const RULE: &str = "rule";
    pub const GRANT: &str = "grant";
    pub const TARGETS: &str = "targets";
    pub const REQUIRED: &str = "required";
    pub const OPTIONAL: &str = "optional";
    pub const MAPPING: &str = "mapping";
    pub const ROLE: &str = "role";
    pub const GROUP: &str = "group";
    pub const CONDITIONS: &str = "conditions";
    pub const NOTE: &str = "note";
    pub const IDENTITY_PROVIDERS: &str = "identityProviders";
    pub const ALIAS: &str = "alias";
    pub const MAPPERS: &str = "mappers";
    pub const FIRST_BROKER_LOGIN_FLOW: &str = "firstBrokerLoginFlow";
    pub const POST_BROKER_LOGIN_FLOW: &str = "postBrokerLoginFlow";
    pub const LOCALIZATION: &str = "localization";
    pub const FEDERATED_IDENTITIES: &str = "federatedIdentities";
    pub const CONSENTS: &str = "consents";
    pub const TENANT: &str = "tenant";
    pub const REALMS: &str = "realms";
    pub const DOMAINS: &str = "domains";
    pub const ORGANIZATIONS: &str = "organizations";
    pub const IDENTITY_PROVIDER: &str = "identityProvider";
}

/// File extensions of documents.
pub mod extension {
    pub const JSON: &str = "json";
    pub const YAML: [&str; 2] = ["yaml", "yml"];
}

/// Names the ids of imported entities are derived from, below their realm, client, parent group
/// or user; distinct from the names of built-in entities.
pub mod derivation {
    pub const SEPARATOR: &str = ":";
    pub const CLIENT_SCOPE: &str = "imported-client-scope";
    pub const CLIENT: &str = "imported-client";
    pub const REALM_ROLE: &str = "imported-realm-role";
    pub const CLIENT_ROLE: &str = "imported-client-role";
    pub const GROUP: &str = "imported-group";
    pub const USER: &str = "imported-user";
    pub const SERVICE_ACCOUNT: &str = "imported-service-account";
    pub const PASSWORD: &str = "imported-password";
    pub const POLICY: &str = "imported-policy";
    pub const PERMISSION: &str = "imported-permission";
    pub const IDENTITY_PROVIDER: &str = "imported-identity-provider";
    pub const IDENTITY_PROVIDER_MAPPER: &str = "imported-identity-provider-mapper";
    pub const ORGANIZATION: &str = "imported-organization";
}

/// Entity tags of `ETag` and `If-Match` (RFC 9110 section 8.8.3).
pub mod entity_tag {
    pub const QUOTE: char = '"';
    /// Prefix of a weak tag, which never matches `If-Match`.
    pub const WEAK: &str = "W/";
    /// `If-Match: *`: any current version.
    pub const ANY: &str = "*";
    /// Between the tags of an `If-Match` list.
    pub const LIST: char = ',';
}

pub mod separator {
    pub const PATH: &str = "/";
    /// Between an attribute's name and value in the `q` filter of user listings.
    pub const ATTRIBUTE: char = ':';
    /// Between the names a message lists.
    pub const LIST: &str = ", ";
}

pub mod limit {
    use std::time::Duration;

    use kc_model::duration::days;
    use kc_model::{Length, Range};

    pub const DEFAULT_PAGE_SIZE: u32 = 100;
    pub const MIN_PAGE_SIZE: u32 = 1;
    pub const MAX_PAGE_SIZE: u32 = 1_000;
    pub const DEFAULT_QUERY_PAGE_SIZE: u32 = 20;
    pub const MAX_QUERY_PAGE_SIZE: u32 = 100;
    /// How far a user query's role and group criteria may expand.
    pub const QUERY_BREADTH: kc_core::Breadth = kc_core::Breadth {
        roles: 1_000,
        groups: 1_000,
    };
    /// Attribute pairs in one user search.
    pub const MAX_ATTRIBUTE_FILTERS: usize = 16;
    /// Users read at once while a listing keeps those fine-grained permissions show.
    pub const SCAN_BATCH: u32 = 100;
    /// Users a filtered listing reads for one page at most; the page may then be short.
    pub const SCAN_BUDGET: usize = 1_000;
    pub const ATTRIBUTE_FILTERS: Range<usize> = Range::at_most(MAX_ATTRIBUTE_FILTERS);
    /// Longest time a rotated client secret stays valid.
    pub const MAX_SECRET_GRACE: Duration = days(30);
    pub const CREDENTIAL_LABEL: Length = kc_model::CREDENTIAL_LABEL_LENGTH;
    /// The values of the recurring parts of a time window.
    pub const MONTHS: Range<u32> = Range::between(1, 12);
    pub const DAYS_OF_MONTH: Range<u32> = Range::between(1, 31);
    pub const HOURS: Range<u32> = Range::between(0, 23);
    pub const MINUTES: Range<u32> = Range::between(0, 59);
    pub const MAX_MESSAGE_KEY_CHARS: usize = 255;
    pub const MAX_MESSAGE_TEXT_CHARS: usize = 10_000;
    pub const MAX_MESSAGES: usize = 5_000;
    /// Longest clock difference tolerated with an identity provider.
    pub const MAX_CLOCK_SKEW_SECONDS: u64 = 300;
    pub const CLOCK_SKEW_SECONDS: Range<u64> = Range::at_most(MAX_CLOCK_SKEW_SECONDS);
    /// Bounds of how long an identity provider's assertions may be accepted.
    pub const MIN_ASSERTION_LIFETIME_SECONDS: u64 = 1;
    pub const MAX_ASSERTION_LIFETIME_SECONDS: u64 = 3_600;
    pub const ASSERTION_LIFETIME_SECONDS: Range<u64> = Range::between(
        MIN_ASSERTION_LIFETIME_SECONDS,
        MAX_ASSERTION_LIFETIME_SECONDS,
    );
    /// Keys of localized texts.
    pub const MESSAGE_KEY: Length = Length::new(Range::at_most(MAX_MESSAGE_KEY_CHARS));
    pub const MESSAGE_TEXT: Length = Length::new(Range::at_most(MAX_MESSAGE_TEXT_CHARS));
    /// Localized texts of one locale.
    pub const MESSAGES: Range<usize> = Range::at_most(MAX_MESSAGES);
}

pub mod media_type {
    pub const JSON: &str = "application/json";
    /// RFC 9512.
    pub const YAML: &str = "application/yaml";
    /// Older names of YAML, still taken in requests.
    pub const YAML_ALIASES: [&str; 3] = ["application/x-yaml", "text/yaml", "text/x-yaml"];
    /// Between the media ranges of `Accept`.
    pub const RANGES: char = ',';
    /// The parameter giving a media range's weight in `Accept`.
    pub const QUALITY: &str = "q=";
    /// The weight of a media range without one.
    pub const FULL_QUALITY: f32 = 1.0;
    /// RFC 9457.
    pub const PROBLEM_JSON: &str = "application/problem+json";
    pub const SAML_METADATA: &str = kc_saml::vocabulary::METADATA_MEDIA_TYPE;
    /// Generic XML, also taken for SAML metadata.
    pub const XML: [&str; 2] = ["application/xml", "text/xml"];
    /// Before the parameters of a media type, e.g. `; charset=utf-8`.
    pub const PARAMETERS: char = ';';
}
