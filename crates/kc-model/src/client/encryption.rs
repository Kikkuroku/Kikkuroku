use serde::{Deserialize, Serialize};

use super::JwksSource;
use crate::jwe::JweAlgorithms;

/// What is encrypted for the client (OpenID Connect Dynamic Client Registration section 2),
/// and the keys it is encrypted for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientEncryption {
    /// The client's keys content is encrypted for; when absent, those of its
    /// `private_key_jwt` or `self_signed_tls_client_auth` authentication.
    #[serde(default)]
    pub keys: Option<JwksSource>,
    /// How ID tokens are encrypted for the client; only signed when absent.
    #[serde(default)]
    pub id_token: Option<JweAlgorithms>,
    /// How user info is encrypted for the client; plain JSON when absent.
    #[serde(default)]
    pub userinfo: Option<JweAlgorithms>,
}
