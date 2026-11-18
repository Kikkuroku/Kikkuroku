//! JSON members named in field errors.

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
pub const CONTEXT_WORDS: &str = "contextWords";
pub const MAX_LENGTH: &str = "maxLength";
pub const MAX: &str = "max";
pub const GRACE_PERIOD: &str = "gracePeriodSeconds";
pub const IDLE: &str = "idleSeconds";
pub const MAX_LIFESPAN: &str = "maxLifespanSeconds";
pub const SSO: &str = "sso";
pub const REMEMBER_ME: &str = "rememberMe";
pub const OFFLINE: &str = "offline";
pub const CLIENT: &str = "client";
pub const USER: &str = "user";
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
pub const STEP_UP: &str = "stepUp";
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
pub const SEED: &str = "seed";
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
pub const MODULE: &str = "module";
pub const SETTINGS: &str = "settings";
/// Why a realm's component is refused: the server provides a provider of its name.
pub const SERVER_PROVIDER: &str = "the server provides a provider of this name";
/// Why a secret setting is refused.
pub const SECRET_NOT_TEXT: &str = "a secret setting is text";
/// Why a module is refused.
pub const UNKNOWN_MODULE: &str = "no module of this hash was uploaded to the realm";
/// Why a use of a realm's component is refused: its component does not implement the use.
pub const UNSUPPORTED_POINT: &str =
    "the component of this installation does not implement this use";
pub const VALIDATOR: &str = "validator";
/// Why an imported component is refused.
pub const MISSING_MODULE: &str = "neither the document nor the realm holds a module of this hash";
/// Why an imported module is refused.
pub const HASH_MISMATCH: &str = "not the SHA-256 of the module's bytes";
pub const OPERATION: &str = "operation";
