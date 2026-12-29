//! OAuth 2.1 / OpenID Connect names, values and separators used by this crate.

/// Request parameter names.
pub mod param {
    pub const GRANT_TYPE: &str = "grant_type";
    pub const SCOPE: &str = "scope";
    pub const CLIENT_ID: &str = "client_id";
    pub const CLIENT_SECRET: &str = "client_secret";
    pub const CLIENT_ASSERTION: &str = "client_assertion";
    pub const CLIENT_ASSERTION_TYPE: &str = "client_assertion_type";
    pub const REFRESH_TOKEN: &str = "refresh_token";
    pub const CODE: &str = "code";
    pub const REDIRECT_URI: &str = "redirect_uri";
    pub const CODE_VERIFIER: &str = "code_verifier";
    pub const TOKEN: &str = "token";
    pub const TOKEN_TYPE_HINT: &str = "token_type_hint";
    pub const RESPONSE_TYPE: &str = "response_type";
    pub const RESPONSE_MODE: &str = "response_mode";
    pub const STATE: &str = "state";
    pub const NONCE: &str = "nonce";
    pub const CODE_CHALLENGE: &str = "code_challenge";
    pub const CODE_CHALLENGE_METHOD: &str = "code_challenge_method";
    pub const PROMPT: &str = "prompt";
    pub const MAX_AGE: &str = "max_age";
    pub const LOGIN_HINT: &str = "login_hint";
    pub const ACR_VALUES: &str = "acr_values";
    pub const CLAIMS: &str = "claims";
    pub const UI_LOCALES: &str = "ui_locales";
    pub const REQUEST: &str = "request";
    pub const REQUEST_URI: &str = "request_uri";
    pub const ERROR: &str = "error";
    pub const ERROR_DESCRIPTION: &str = "error_description";
    pub const ISSUER: &str = "iss";
    /// The JWT carrying a JWT-secured authorization response (JARM section 2.3).
    pub const RESPONSE: &str = "response";
    pub const ID_TOKEN_HINT: &str = "id_token_hint";
    pub const POST_LOGOUT_REDIRECT_URI: &str = "post_logout_redirect_uri";
    pub const SUBJECT_TOKEN: &str = "subject_token";
    pub const SUBJECT_TOKEN_TYPE: &str = "subject_token_type";
    /// The token of whoever acts for the subject (RFC 8693 section 2.1).
    pub const ACTOR_TOKEN: &str = "actor_token";
    pub const ACTOR_TOKEN_TYPE: &str = "actor_token_type";
    pub const REQUESTED_TOKEN_TYPE: &str = "requested_token_type";
    pub const AUDIENCE: &str = "audience";
    /// A protected resource the token is for (RFC 8707 section 2).
    pub const RESOURCE: &str = "resource";
    /// The thumbprint of the DPoP key the authorization code is bound to (RFC 9449 section 10).
    pub const DPOP_JKT: &str = "dpop_jkt";
    /// The user a token exchange impersonates (as in Keycloak): an id or a username.
    pub const REQUESTED_SUBJECT: &str = "requested_subject";
    /// The user an impersonation request acts as: an id or a username.
    pub const TARGET: &str = "target";
    pub const DEVICE_CODE: &str = "device_code";
    pub const USER_CODE: &str = "user_code";
    /// The JWT a JWT bearer grant presents (RFC 7523 section 2.1).
    pub const ASSERTION: &str = "assertion";
    /// The handle of a backchannel authentication request (CIBA section 7.3).
    pub const AUTH_REQ_ID: &str = "auth_req_id";
    pub const LOGIN_HINT_TOKEN: &str = "login_hint_token";
    pub const BINDING_MESSAGE: &str = "binding_message";
    pub const REQUESTED_EXPIRY: &str = "requested_expiry";
    pub const CLIENT_NOTIFICATION_TOKEN: &str = "client_notification_token";
    /// Access to a resource server's resources asked for: `resource#scope,scope`, `resource`
    /// or `#scope,scope`.
    pub const PERMISSION: &str = "permission";
    /// Whether the granted permissions name their resources (`true` unless `false`).
    pub const RESPONSE_INCLUDE_RESOURCE_NAME: &str = "response_include_resource_name";
    /// The form parameter carrying a logout token to a client's back-channel logout URL.
    pub const LOGOUT_TOKEN: &str = "logout_token";
    /// The alias of the identity provider to sign in with.
    pub const IDP_HINT: &str = "kc_idp_hint";
    /// The required action the client asks the signed-in user to go through, and, in the
    /// response, how it ended.
    pub const ACTION: &str = "kc_action";
    pub const ACTION_STATUS: &str = "kc_action_status";
    /// The locale the user picks on the login pages.
    pub const LOCALE: &str = "kc_locale";
}

/// `response_type` values; only the authorization code flow is supported.
pub mod response_type {
    pub const CODE: &str = "code";
}

/// `response_mode` values.
pub mod response_mode {
    pub const QUERY: &str = "query";
    pub const FRAGMENT: &str = "fragment";
    pub const FORM_POST: &str = "form_post";
    /// JWT-secured responses (JARM) in the response type's default mode: the query for codes.
    pub const JWT: &str = "jwt";
    pub const QUERY_JWT: &str = "query.jwt";
    pub const FRAGMENT_JWT: &str = "fragment.jwt";
    pub const FORM_POST_JWT: &str = "form_post.jwt";
}

/// `prompt` values.
pub mod prompt {
    pub const NONE: &str = "none";
    pub const LOGIN: &str = "login";
    pub const CONSENT: &str = "consent";
    pub const SELECT_ACCOUNT: &str = "select_account";
    pub const CREATE: &str = "create";
}

/// `client_assertion_type` of `private_key_jwt` (RFC 7523).
pub const JWT_BEARER_ASSERTION: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// `token_type_hint` values (RFC 7009 section 2.1).
/// JWE header values (RFC 7516).
pub mod jwe {
    /// The `cty` of a JWE holding a signed JWT (OpenID Connect Core section 10.2).
    pub const NESTED_JWT: &str = "JWT";
}

/// Token type identifiers of token exchange (RFC 8693 section 3).
pub mod exchanged_token_type {
    pub const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
    pub const REFRESH_TOKEN: &str = "urn:ietf:params:oauth:token-type:refresh_token";
    pub const ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
}

/// Why a registration request's metadata is refused (RFC 7591 section 3.2.2).
pub mod registration {
    pub const CLIENT_ID_ASSIGNED: &str = "client_id is assigned by the server";
    pub const CLIENT_ID_MISMATCH: &str = "client_id differs from the registered client's";
    pub const REDIRECT_URIS: &str = "redirect_uris must be absolute URIs without fragments, and the authorization code grant needs one";
    pub const UNSUPPORTED_GRANT_TYPE: &str = "unsupported grant type: ";
    pub const UNSUPPORTED_RESPONSE_TYPES: &str =
        "only the code response type is supported, with the authorization code grant";
    pub const JWKS_URI: &str = "jwks_uri is not a URI";
    pub const KEYS_REQUIRED: &str = "private_key_jwt needs jwks_uri or a jwks object";
    pub const ENCRYPTION_KEYS_REQUIRED: &str =
        "a client content is encrypted for needs jwks_uri or a jwks object";
    pub const ENC_WITHOUT_ALG: &str = "an *_enc member needs its *_alg member";
    pub const UNSUPPORTED_ENCRYPTION: &str = "unsupported encryption algorithm: ";
    pub const UNSUPPORTED_AUTH_METHOD: &str = "unsupported token_endpoint_auth_method: ";
    pub const UNSUPPORTED_DELIVERY_MODE: &str = "unsupported backchannel_token_delivery_mode: ";
    pub const UNKNOWN_SCOPE: &str = "unknown client scope: ";
    pub const TLS_IDENTITY: &str = "tls_client_auth needs exactly one valid tls_client_auth_subject_dn or tls_client_auth_san_* value";
    pub const UNTRUSTED_SENDER: &str = "the request does not come from a trusted host";
    pub const UNTRUSTED_URI: &str = "the URI does not point to a trusted host: ";
    pub const TOO_MANY_CLIENTS: &str = "the realm holds as many clients as registrations allow";
    pub const QUOTA_REACHED: &str = "the tenant holds as many clients as its quotas allow";
    pub const SCOPE_NOT_ALLOWED: &str = "the client scope is not allowed for registered clients: ";
}

pub mod token_type_hint {
    pub const ACCESS_TOKEN: &str = "access_token";
    pub const REFRESH_TOKEN: &str = "refresh_token";
}

/// Members of an introspection response (RFC 7662 section 2.2) this crate adds itself.
pub mod introspection {
    pub const ACTIVE: &str = "active";
    pub const TOKEN_TYPE: &str = "token_type";
    pub const USERNAME: &str = "username";
}

/// Values advertised in provider metadata.
pub mod metadata {
    pub const RESPONSE_TYPE_CODE: &str = "code";
    pub const SUBJECT_TYPE_PUBLIC: &str = "public";
    pub const AUTH_METHOD_NONE: &str = "none";
    pub const AUTH_METHOD_CLIENT_SECRET_BASIC: &str = "client_secret_basic";
    pub const AUTH_METHOD_CLIENT_SECRET_POST: &str = "client_secret_post";
    pub const AUTH_METHOD_PRIVATE_KEY_JWT: &str = "private_key_jwt";
    /// The only backchannel token delivery mode (CIBA section 4).
    pub const BACKCHANNEL_DELIVERY_POLL: &str = "poll";
    pub const BACKCHANNEL_DELIVERY_PING: &str = "ping";
    pub const AUTH_METHOD_TLS_CLIENT_AUTH: &str = "tls_client_auth";
    pub const AUTH_METHOD_SELF_SIGNED_TLS_CLIENT_AUTH: &str = "self_signed_tls_client_auth";
}

/// `token_type` of issued access tokens.
pub const BEARER: &str = "Bearer";
/// `token_type` of exchanged tokens that are not access tokens (RFC 8693 section 2.2.1).
pub const NOT_APPLICABLE: &str = "N_A";

/// `typ` headers that tell the issued JWTs apart (RFC 8725 section 3.11).
pub mod token_type {
    pub const ACCESS: &str = "at+jwt";
    pub const ID: &str = "JWT";
    pub const REFRESH: &str = "refresh+jwt";
    pub const LOGOUT: &str = "logout+jwt";
    pub const IMPERSONATION_LINK: &str = "impersonation-link+jwt";
}

/// What loopback redirect URIs of native apps are made of.
pub mod redirect_uri {
    pub const HTTP: &str = "http";
    /// The name of the loopback interface.
    pub const LOCALHOST: &str = "localhost";
}

/// HTTP `Authorization` schemes, matched case-insensitively.
pub mod scheme {
    pub const BASIC: &str = "Basic";
    pub const BEARER: &str = "Bearer";
    pub const DPOP: &str = "DPoP";
}

/// `WWW-Authenticate` challenges of resource servers (RFC 6750 section 3, RFC 9470 section 3).
pub mod challenge {
    pub const ERROR: &str = "error";
    pub const INSUFFICIENT_USER_AUTHENTICATION: &str = "insufficient_user_authentication";
    /// Between the scheme and its first parameter.
    pub const SCHEME_SEPARATOR: &str = " ";
    pub const PARAMETER_SEPARATOR: &str = ", ";
    pub const ASSIGNMENT: &str = "=";
    pub const QUOTE: &str = "\"";
}

/// What client policies refuse.
pub mod client_policy {
    pub const PKCE: &str = "the client policy requires PKCE";
    pub const AUTHENTICATOR: &str =
        "the client policy does not allow the client's authentication method";
    pub const CLIENT_URIS: &str = "the client policy requires https URIs";
    pub const PUSHED: &str = "the client policy requires pushed authorization requests";
    pub const DPOP: &str = "the client policy requires DPoP-bound tokens";
    pub const HOLDER_OF_KEY: &str = "the client policy requires certificate-bound tokens";
    pub const REQUEST_OBJECTS: &str = "the client policy requires signed request objects";
    pub const CONSENT: &str = "the client policy requires user consent";
    pub const FULL_SCOPE: &str = "the client policy forbids full scope";
    pub const CONFIDENTIAL: &str = "the client policy allows only confidential clients";
    pub const SIGNED_RESPONSES: &str =
        "the client policy requires JWT-secured authorization responses";
    pub const FRONTCHANNEL_LOGOUT: &str = "the client policy does not allow front-channel logout";
    pub const ALGORITHMS: &str = "the client policy does not allow the client's signing algorithms";
    pub const RESOURCES: &str = "the client policy requires the resource parameter";
    pub const ENCRYPTION: &str =
        "the client policy does not allow the client's encryption algorithms";
}

/// Assertions presented as authorization grants (RFC 7523 section 2.1): what makes one invalid.
pub mod grant_assertion {
    pub const MALFORMED: &str = "the assertion is not a signed JWT";
    pub const CLAIMS: &str = "the assertion lacks iss, sub, aud or exp";
    pub const UNKNOWN_ISSUER: &str = "no identity provider accepts assertions of the issuer";
    pub const AMBIGUOUS_ISSUER: &str =
        "more than one identity provider accepts assertions of the issuer";
    pub const PROVIDER_NOT_ALLOWED: &str =
        "the client may not exchange assertions of the identity provider";
    pub const ALGORITHM: &str =
        "the assertion is signed with an algorithm the identity provider may not use";
    pub const KEYS_UNAVAILABLE: &str = "the identity provider's keys are unavailable";
    pub const SIGNATURE: &str =
        "the assertion's signature does not verify with the identity provider's keys";
    pub const AUDIENCE: &str =
        "the assertion's aud must name this server's issuer or token endpoint, and nothing else";
    pub const EXPIRED: &str = "the assertion expired";
    pub const NOT_YET_VALID: &str = "the assertion is not valid yet";
    pub const ISSUED_IN_FUTURE: &str = "the assertion was issued in the future";
    pub const TOO_OLD: &str = "the assertion was issued too long ago";
    pub const LIFETIME: &str =
        "the assertion has no iat and is valid for longer than the identity provider allows";
    pub const NO_ID: &str = "the assertion lacks jti";
    pub const REPLAYED: &str = "the assertion was used before";
    pub const UNLINKED_SUBJECT: &str = "no user is linked to the assertion's subject";
    pub const ACCOUNT_NOT_SET_UP: &str = "the user has required actions pending";
}

/// Request objects (RFC 9101): what makes one invalid.
pub mod request_object {
    pub const MALFORMED: &str = "the request object is not a signed JWT";
    pub const NO_CLIENT_KEYS: &str = "the client has no keys to verify request objects with";
    pub const ALGORITHM: &str =
        "the request object is signed with an algorithm the client may not use";
    pub const SIGNATURE: &str =
        "the request object's signature does not verify with the client's keys";
    pub const CLAIMS: &str =
        "the request object is not a JSON object with iss, aud, client_id and exp";
    pub const ISSUER: &str = "the request object's iss and client_id must name the client";
    pub const AUDIENCE: &str = "the request object's aud must name this server";
    pub const EXPIRED: &str = "the request object expired";
    pub const NOT_YET_VALID: &str = "the request object is not valid yet";
    pub const LIFETIME: &str = "the request object is valid for more than an hour";
    pub const REPLAYED: &str = "the request object was used before";
    pub const NESTED: &str = "a request object must not hold request or request_uri";
    pub const ENCRYPTION: &str =
        "the request object is encrypted with algorithms the client may not use";
    pub const UNDECRYPTABLE: &str = "the request object does not decrypt with the realm's keys";
}

/// DPoP (RFC 9449).
pub mod dpop {
    /// The request header carrying a proof.
    pub const HEADER: &str = "DPoP";
    /// The `typ` of proofs.
    pub const PROOF_TYPE: &str = "dpop+jwt";
    /// The `token_type` of bound access tokens.
    pub const TOKEN_TYPE: &str = "DPoP";
    pub const MALFORMED: &str = "the DPoP proof is not a signed JWT";
    pub const WRONG_TYPE: &str = "the DPoP proof's typ must be dpop+jwt";
    pub const SYMMETRIC: &str = "the DPoP proof must be signed with an asymmetric algorithm";
    pub const NO_KEY: &str = "the DPoP proof's header has no jwk";
    pub const SIGNATURE: &str = "the DPoP proof's signature does not verify with its jwk";
    pub const CLAIMS: &str = "the DPoP proof lacks jti, htm, htu or iat";
    pub const METHOD: &str = "the DPoP proof's htm differs from the request's method";
    pub const URL: &str = "the DPoP proof's htu differs from the request's URL";
    pub const STALE: &str = "the DPoP proof was not issued just now";
    pub const TOKEN_HASH: &str = "the DPoP proof's ath does not match the access token";
    pub const REPLAYED: &str = "the DPoP proof was used before";
    pub const MISSING: &str = "the client requires a DPoP proof";
    pub const KEY_MISMATCH: &str = "the DPoP proof's key is not the one the grant is bound to";
}

/// Client session notes.
pub mod note {
    /// The `acr` of the authentication that created the session.
    pub const ACR: &str = "acr";
    /// The ids of the organizations the login chose for the organization scope,
    /// space-delimited.
    pub const ORGANIZATIONS: &str = "organizations";
    /// The id of the user the login lets act for its user.
    pub const DELEGATE: &str = "delegate";
    /// The client id of the client whose service account the delegate is.
    pub const DELEGATE_CLIENT: &str = "delegate-client";
}

/// Action links: URLs of the realm carrying a signed, single-use token.
pub mod action_link {
    /// Where action links lead, relative to the realm's issuer.
    pub const PATH: &str = "/login-actions/action-token";
    /// The query (and form) parameter carrying the action token.
    pub const KEY: &str = "key";
}

/// The links that open a session of a user for whoever impersonates them.
pub mod impersonation_link {
    pub const LIFESPAN_SECS: i64 = 60;
    pub const ID_BYTES: usize = 16;
}

/// User session notes about impersonation, for session note mappers to show.
pub mod impersonation_note {
    /// On a session someone else acts in: the actor's id.
    pub const IMPERSONATOR_ID: &str = "IMPERSONATOR_ID";
    /// On a session someone else acts in: the actor's username.
    pub const IMPERSONATOR_USERNAME: &str = "IMPERSONATOR_USERNAME";
    /// On an actor's session while the session they act in lasts: the id of its user.
    pub const TARGET: &str = "impersonation.target";
}

/// Scopes requested with an argument, as `name:argument`.
pub mod scope_argument {
    /// Between a scope's name and its argument.
    pub const SEPARATOR: char = ':';
    /// The argument that asks for all of something, e.g. `organization:*`.
    pub const ANY: &str = "*";
}

/// Namespaces of single-use entries.
pub mod single_use {
    pub const AUTHORIZATION_CODE: &str = "code";
    /// What a redeemed code issued, for revoking it when the code comes again.
    pub const REDEEMED_CODE: &str = "code-redeemed";
    pub const PUSHED_REQUEST: &str = "par";
    pub const DEVICE_CODE: &str = "device";
    pub const USER_CODE: &str = "device-user";
    pub const BACKCHANNEL_REQUEST: &str = "ciba";
    pub const BACKCHANNEL_CALLBACK: &str = "ciba-callback";
    /// The request of a client that waits for a user's decision, by client and user.
    pub const BACKCHANNEL_PENDING: &str = "ciba-pending";
    pub const CLIENT_ASSERTION: &str = "client-assertion";
    /// Assertions of identity providers exchanged with the JWT bearer grant.
    pub const GRANT_ASSERTION: &str = "grant-assertion";
    /// Back-channel logout tokens of identity providers.
    pub const LOGOUT_TOKEN: &str = "logout-token";
    pub const DPOP_PROOF: &str = "dpop";
    /// Request objects naming a `jti`, taken once.
    pub const REQUEST_OBJECT: &str = "request-object";
    /// The value key that holds an entry's serialized record.
    pub const RECORD: &str = "record";
    /// The value key that holds the form a pushed request came in.
    pub const REQUEST_FORM: &str = "form";
}

/// The forms of an authorization request, as pushed requests keep them.
pub mod request_form {
    pub const PARAMETERS: &str = "parameters";
    pub const SIGNED_OBJECT: &str = "signed-object";
}

pub mod separator {
    /// Between the parts of a single-use entry key.
    pub const KEY: &str = ":";
    /// Between client id and secret in Basic credentials (RFC 6749 section 2.3.1).
    pub const BASIC_CREDENTIALS: char = ':';
    /// Between an authorization scheme and its credentials.
    pub const SCHEME: char = ' ';
    /// Between first and last name in the `name` claim.
    pub const NAME_PARTS: &str = " ";
}

/// `application/x-www-form-urlencoded` details.
pub mod form_encoding {
    pub const ENCODED_SPACE: char = '+';
    pub const SPACE: &str = " ";
}

/// The most bytes of an authorization request and of its parameters that are stored with the
/// login.
pub mod limit {
    /// All parameter names and values together.
    pub const AUTHORIZATION_REQUEST_BYTES: usize = 32 * 1024;
    pub const STATE_BYTES: usize = 4096;
    pub const NONCE_BYTES: usize = 1024;
    pub const SCOPE_BYTES: usize = 4096;
    pub const LOGIN_HINT_BYTES: usize = 1024;
    pub const CLAIMS_BYTES: usize = 8192;
    pub const ACR_VALUES_BYTES: usize = 1024;
    pub const UI_LOCALES_BYTES: usize = 1024;
    /// A SHA-256 digest in unpadded base64url: an `S256` code challenge (RFC 7636 section
    /// 4.2) and a JWK thumbprint (RFC 7638).
    pub const SHA256_DIGEST_CHARS: usize = 43;
    /// Characters of base64url besides ASCII letters and digits.
    pub const BASE64URL_SYMBOLS: [char; 2] = ['-', '_'];
}

/// PKCE code verifier length bounds (RFC 7636 section 4.1).
pub mod pkce {
    pub const MIN_VERIFIER_LENGTH: usize = 43;
    pub const MAX_VERIFIER_LENGTH: usize = 128;
    /// Characters allowed in a verifier besides ASCII letters and digits.
    pub const VERIFIER_SYMBOLS: [char; 4] = ['-', '.', '_', '~'];
    /// The only supported challenge method.
    pub const S256: &str = "S256";
}

/// Name an offline session's id is derived under from its online session.
pub const OFFLINE_SESSION_DERIVATION: &str = "offline";

/// Prefix of `request_uri` values of pushed authorization requests (RFC 9126).
pub const PUSHED_REQUEST_URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";

/// User codes of the device grant (RFC 8628 section 6.1): no vowels, no ambiguous characters.
pub mod user_code {
    pub const ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
    pub const LENGTH: usize = 8;
    /// Shown after the first half of the code; ignored when the user types it.
    pub const SEPARATOR: char = '-';
    /// Random bytes drawn per code; bytes at or above [`UNBIASED_LIMIT`] are skipped.
    pub const RANDOM_BYTES: usize = 32;
    pub const UNBIASED_LIMIT: u8 = 240;
}

/// Random bytes in a device code.
pub const DEVICE_CODE_BYTES: usize = 32;

/// Client-initiated backchannel authentication (OpenID Connect CIBA Core 1.0).
pub mod ciba {
    /// Random bytes in an `auth_req_id`.
    pub const AUTH_REQ_ID_BYTES: usize = 32;
    /// Random bytes in the token the authentication device calls back with.
    pub const CALLBACK_TOKEN_BYTES: usize = 32;
    /// The longest binding message, in characters.
    pub const BINDING_MESSAGE_MAX_CHARS: usize = 50;
    /// Characters a binding message may hold besides ASCII letters and digits.
    pub const BINDING_MESSAGE_SYMBOLS: [char; 9] = [' ', '-', '.', '_', '+', '/', '!', '?', '#'];
    /// The longest `client_notification_token`.
    pub const NOTIFICATION_TOKEN_MAX_CHARS: usize = 1024;
    /// Characters of a `client_notification_token` besides ASCII letters and digits (RFC 6750
    /// `b64token`).
    pub const NOTIFICATION_TOKEN_SYMBOLS: [char; 6] = ['-', '.', '_', '~', '+', '/'];
    /// Ends a `client_notification_token` any number of times.
    pub const NOTIFICATION_TOKEN_PADDING: char = '=';

    /// Errors of the failed login events that record a request turned down on the device.
    pub mod event_error {
        /// The user did not approve the request.
        pub const CONSENT_DENIED: &str = "consent_denied";
        /// The request was cancelled on the device.
        pub const NOT_ALLOWED: &str = "not_allowed";
    }
}

/// Random bytes in a pushed request's `request_uri`.
pub const PUSHED_REQUEST_BYTES: usize = 32;

/// Random bytes in an authorization code.
pub const AUTHORIZATION_CODE_BYTES: usize = 32;

/// Members of a logout token's `events` claim.
pub mod logout_event {
    /// Marks a JWT as a logout token (OpenID Connect Back-Channel Logout 1.0 section 2.4).
    pub const BACKCHANNEL_LOGOUT: &str = "http://schemas.openid.net/event/backchannel-logout";
    /// Asks the client to drop its offline tokens as well.
    pub const REVOKE_OFFLINE_ACCESS: &str = "revoke_offline_access";
}

/// Seconds a logout token stays valid.
pub const LOGOUT_TOKEN_LIFESPAN_SECS: i64 = 120;

/// Logout tokens sent at the same time.
pub const BACKCHANNEL_CONCURRENCY: usize = 8;

/// Query parameters of a front-channel logout URL (OpenID Connect Front-Channel Logout 1.0
/// section 2).
pub mod frontchannel {
    pub const ISSUER: &str = "iss";
    pub const SESSION_ID: &str = "sid";
}

/// What a `uma-ticket` grant answers instead of a requesting party token (`response_mode`).
pub mod uma_response_mode {
    /// Whether anything asked for was granted.
    pub const DECISION: &str = "decision";
    /// The granted permissions.
    pub const PERMISSIONS: &str = "permissions";
}

/// How a `permission` parameter is written: the resource, then the scopes after the separator.
pub mod permission_request {
    pub const SCOPES_SEPARATOR: char = '#';
    pub const SCOPE_SEPARATOR: char = ',';
    pub const FALSE: &str = "false";
}
