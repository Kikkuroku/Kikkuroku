//! Keycloak's client attributes.

pub(crate) const ACCESS_TOKEN_LIFESPAN: &str = "access.token.lifespan";
pub(crate) const DEVICE_GRANT: &str = "oauth2.device.authorization.grant.enabled";
pub(crate) const TOKEN_EXCHANGE: &str = "standard.token.exchange.enabled";
/// Whether token exchange may impersonate users (`requested_subject`): `true` or `false`, as a
/// widely used Keycloak extension names it.
pub(crate) const IMPERSONATION_EXCHANGE: &str = "impersonation.token-exchange.enabled";
pub(crate) const JWT_AUTHORIZATION_GRANT: &str = "oauth2.jwt.authorization.grant.enabled";
/// The aliases of the identity providers whose assertions the client may exchange,
/// separated by `LIST_SEPARATOR`.
pub(crate) const JWT_AUTHORIZATION_GRANT_PROVIDERS: &str = "oauth2.jwt.authorization.grant.idp";
pub(crate) const CIBA_GRANT: &str = "oidc.ciba.grant.enabled";
/// `poll` or `ping`, as natively.
pub(crate) const CIBA_DELIVERY_MODE: &str = "ciba.backchannel.token.delivery.mode";
pub(crate) const CIBA_NOTIFICATION_ENDPOINT: &str = "ciba.backchannel.client.notification.endpoint";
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
/// The JWE `alg` and `enc` ID tokens are encrypted with.
pub(crate) const ID_TOKEN_ENCRYPTION_ALG: &str = "id.token.encrypted.response.alg";
pub(crate) const ID_TOKEN_ENCRYPTION_ENC: &str = "id.token.encrypted.response.enc";
/// The JWE `alg` and `enc` user info is encrypted with.
pub(crate) const USERINFO_ENCRYPTION_ALG: &str = "user.info.encrypted.response.alg";
pub(crate) const USERINFO_ENCRYPTION_ENC: &str = "user.info.encrypted.response.enc";
/// The JWE `alg` and `enc` encrypted request objects must use.
pub(crate) const REQUEST_OBJECT_ENCRYPTION_ALG: &str = "request.object.encryption.alg";
pub(crate) const REQUEST_OBJECT_ENCRYPTION_ENC: &str = "request.object.encryption.enc";
/// Whether the client's keys are at `JWKS_URL`: `true` or `false`.
pub(crate) const USE_JWKS_URL: &str = "use.jwks.url";
pub(crate) const JWKS_URL: &str = "jwks.url";
/// Whether the client's keys are the JWK Set in `JWKS_STRING`: `true` or `false`.
pub(crate) const USE_JWKS_STRING: &str = "use.jwks.string";
pub(crate) const JWKS_STRING: &str = "jwks.string";
/// Whether the client may retrieve stored identity provider tokens: `true` or `false`.
pub(crate) const EXTERNAL_TOKEN: &str = "external.token.enabled";
/// The aliases of the identity providers whose stored tokens the client may retrieve,
/// separated by `LIST_SEPARATOR`.
pub(crate) const EXTERNAL_TOKEN_PROVIDERS: &str = "external.token.idp";
pub(crate) const ANY_ALGORITHM: &str = "any";
pub(crate) const NO_ALGORITHM: &str = "none";
/// In `post.logout.redirect.uris`: the redirect URIs count too.
pub(crate) const SAME_AS_REDIRECT_URIS: &str = "+";
pub(crate) const LIST_SEPARATOR: &str = "##";
pub(crate) const TRUE: &str = "true";
pub(crate) const FALSE: &str = "false";
