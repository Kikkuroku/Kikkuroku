use serde::{Deserialize, Serialize};
use url::Url;

use crate::names::Email;
use crate::secret::Secret;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpSettings {
    pub host: String,
    pub port: u16,
    pub encryption: SmtpEncryption,
    pub auth: Option<SmtpAuth>,
    pub from: Email,
    pub from_display_name: Option<String>,
    pub reply_to: Option<Email>,
    pub envelope_from: Option<Email>,
}

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpEncryption {
    /// Implicit TLS from the first byte.
    Tls,
    /// STARTTLS, required: never a plaintext fallback.
    StartTls,
    None,
}

/// How the server authenticates to the SMTP server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mechanism", rename_all = "snake_case")]
pub enum SmtpAuth {
    /// The server's password mechanisms (`PLAIN`, `LOGIN`).
    Password { username: String, password: Secret },
    /// `XOAUTH2` with access tokens obtained through `grant`.
    #[serde(rename = "oauth2")]
    OAuth2 {
        username: String,
        grant: SmtpTokenGrant,
    },
}

impl SmtpAuth {
    #[must_use]
    pub fn username(&self) -> &str {
        match self {
            Self::Password { username, .. } | Self::OAuth2 { username, .. } => username,
        }
    }
}

/// The OAuth 2.0 client credentials grant (RFC 6749 section 4.4) at `token_url` that yields
/// SMTP access tokens; the client authenticates with its secret in the request body.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SmtpTokenGrant {
    pub token_url: Url,
    pub client_id: String,
    pub client_secret: Secret,
    /// Space-separated scopes the token is asked for.
    pub scope: Option<String>,
}
