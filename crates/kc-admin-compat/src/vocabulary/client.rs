//! Members of native clients.

use kc_model::vocabulary::scope;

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
/// Built-in client scopes Keycloak names otherwise: (Keycloak's name, the native one).
pub(crate) const RENAMED_SCOPES: [(&str, &str); 1] = [("kc-admin-api", scope::ADMIN_API)];
pub(crate) const OIDC: &str = "oidc";
pub(crate) const GRANT_TYPES: &str = "grantTypes";
pub(crate) const REDIRECT_URIS: &str = "redirectUris";
pub(crate) const WEB_ORIGINS: &str = "webOrigins";
pub(crate) const ACCESS_TOKEN_LIFESPAN: &str = "accessTokenLifespanSeconds";
pub(crate) const EXCHANGED_REFRESH_TOKENS: &str = "exchangedRefreshTokens";
pub(crate) const IMPERSONATION: &str = "impersonation";
pub(crate) const IMPERSONATION_ENABLED: &str = "enabled";
pub(crate) const IMPERSONATION_DISABLED: &str = "disabled";
pub(crate) const REQUIRE_DPOP: &str = "requireDpop";
pub(crate) const REQUIRE_CERTIFICATE_BINDING: &str = "requireCertificateBinding";
pub(crate) const REQUEST_OBJECTS: &str = "requestObjects";
pub(crate) const AUTHORIZATION_RESPONSE_ALGORITHM: &str = "authorizationResponseAlgorithm";
pub(crate) const ASSERTION_PROVIDERS: &str = "assertionProviders";
pub(crate) const STORED_TOKEN_PROVIDERS: &str = "storedTokenProviders";
pub(crate) const ENCRYPTION: &str = "encryption";
pub(crate) const JWKS_URI: &str = "jwksUri";
pub(crate) const JWKS: &str = "jwks";
pub(crate) const ID_TOKEN: &str = "idToken";
pub(crate) const USERINFO: &str = "userinfo";
pub(crate) const KEY_MANAGEMENT: &str = "keyManagement";
pub(crate) const CONTENT: &str = "content";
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
