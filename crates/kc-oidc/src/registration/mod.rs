//! Dynamic client registration (RFC 7591) and its management protocol (RFC 7592).

mod encryption;
mod information;
mod policy;
mod registrar;
mod requested;

use std::fmt;

use kc_model::realm::CibaDeliveryMode;
use kc_model::{
    Client, ContentEncryptionAlgorithm, KeyManagementAlgorithm, REDACTED, RegistrationAccessToken,
    RegistrationAuth, Secret,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use self::policy::{HostResolver, NoHostResolution};
pub use self::registrar::Registrar;
use crate::vocabulary::metadata;

/// `client_secret_expires_at` of a secret that does not expire (RFC 7591 section 3.2.1).
const NEVER_EXPIRES: i64 = 0;

/// Client metadata a client registers with (RFC 7591 section 2, OpenID Connect Dynamic Client
/// Registration 1.0 section 2). Unknown members are ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct ClientMetadata {
    /// Assigned by the server; an update repeats it (RFC 7592 section 2.2).
    pub client_id: Option<String>,
    pub redirect_uris: Vec<String>,
    /// `client_secret_basic` when absent.
    pub token_endpoint_auth_method: Option<String>,
    /// The authorization code and refresh token grants when absent.
    pub grant_types: Option<Vec<String>>,
    pub response_types: Option<Vec<String>>,
    pub client_name: Option<String>,
    pub client_uri: Option<String>,
    /// The client scopes the client may request besides its default ones.
    pub scope: Option<String>,
    pub jwks_uri: Option<String>,
    pub jwks: Option<Value>,
    pub post_logout_redirect_uris: Vec<String>,
    pub frontchannel_logout_uri: Option<String>,
    pub backchannel_logout_uri: Option<String>,
    pub require_pushed_authorization_requests: bool,
    /// `poll` or `ping` (CIBA section 4); the realm's mode when absent.
    pub backchannel_token_delivery_mode: Option<String>,
    pub backchannel_client_notification_endpoint: Option<String>,
    /// How a `tls_client_auth` certificate names the client: exactly one of these.
    pub tls_client_auth_subject_dn: Option<String>,
    pub tls_client_auth_san_dns: Option<String>,
    pub tls_client_auth_san_uri: Option<String>,
    pub tls_client_auth_san_ip: Option<String>,
    pub tls_client_auth_san_email: Option<String>,
    /// Tokens are bound to the TLS client certificate (RFC 8705 section 3.4).
    pub tls_client_certificate_bound_access_tokens: bool,
    /// JWE `alg` and `enc` of what is encrypted for the client and of its request objects; an
    /// `enc` needs its `alg`, and is `A128CBC-HS256` without one.
    pub id_token_encrypted_response_alg: Option<String>,
    pub id_token_encrypted_response_enc: Option<String>,
    pub userinfo_encrypted_response_alg: Option<String>,
    pub userinfo_encrypted_response_enc: Option<String>,
    pub request_object_encryption_alg: Option<String>,
    pub request_object_encryption_enc: Option<String>,
}

/// What the server registered for a client (RFC 7591 section 3.2.1, RFC 7592 section 3), with
/// a new registration access token. `Debug` redacts the secret and the token.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct ClientInformation {
    pub client_id: String,
    /// Only when a secret was issued by this request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// With a secret: when it expires, in seconds since the epoch; `0`: it does not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret_expires_at: Option<i64>,
    pub registration_access_token: String,
    pub registration_client_uri: String,
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: &'static str,
    pub grant_types: Vec<&'static str>,
    pub response_types: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks: Option<Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frontchannel_logout_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<String>,
    pub require_pushed_authorization_requests: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backchannel_token_delivery_mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backchannel_client_notification_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_subject_dn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_dns: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_email: Option<String>,
    pub tls_client_certificate_bound_access_tokens: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token_encrypted_response_alg: Option<KeyManagementAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token_encrypted_response_enc: Option<ContentEncryptionAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub userinfo_encrypted_response_alg: Option<KeyManagementAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub userinfo_encrypted_response_enc: Option<ContentEncryptionAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_object_encryption_alg: Option<KeyManagementAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_object_encryption_enc: Option<ContentEncryptionAlgorithm>,
}

impl fmt::Debug for ClientInformation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientInformation")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| REDACTED),
            )
            .field("registration_access_token", &REDACTED)
            .field("registration_client_uri", &self.registration_client_uri)
            .finish_non_exhaustive()
    }
}

/// A client after a registration request, with what is handed out once.
#[derive(Debug, Clone)]
pub struct Registered {
    pub client: Client,
    /// A secret issued by this request.
    pub secret: Option<Secret>,
    pub token: RegistrationAccessToken,
}

/// How `client` was registered; the endpoint only manages clients that registered themselves.
fn registration_auth(client: &Client) -> RegistrationAuth {
    client
        .registration
        .as_ref()
        .map_or(RegistrationAuth::Authenticated, |registration| {
            registration.auth
        })
}

const DELIVERY_MODES: [CibaDeliveryMode; 2] = [CibaDeliveryMode::Poll, CibaDeliveryMode::Ping];

fn delivery_mode_name(mode: CibaDeliveryMode) -> &'static str {
    match mode {
        CibaDeliveryMode::Poll => metadata::BACKCHANNEL_DELIVERY_POLL,
        CibaDeliveryMode::Ping => metadata::BACKCHANNEL_DELIVERY_PING,
    }
}
