use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::Timestamp;
use crate::secret::SecretHash;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthentication {
    /// Public client (browser or native app): no credentials, PKCE mandatory.
    None,
    /// `client_secret_basic` / `client_secret_post`.
    ClientSecret(ClientSecret),
    /// `private_key_jwt` (RFC 7523).
    PrivateKeyJwt(JwksSource),
    /// `tls_client_auth` (RFC 8705 section 2.1): a TLS client certificate naming the client.
    TlsClientAuth(CertificateIdentity),
    /// `self_signed_tls_client_auth` (RFC 8705 section 2.2): a TLS client certificate found in
    /// the `x5c` of the client's keys.
    SelfSignedTlsClientAuth(JwksSource),
}

impl ClientAuthentication {
    /// The secret the client authenticates with now, unless it uses no secret.
    #[must_use]
    pub const fn current_secret(&self) -> Option<&StoredSecret> {
        match self {
            Self::ClientSecret(secret) => Some(&secret.current),
            Self::None
            | Self::PrivateKeyJwt(_)
            | Self::TlsClientAuth(_)
            | Self::SelfSignedTlsClientAuth(_) => None,
        }
    }

    /// Whether the client authenticates with the secret `hash` now.
    #[must_use]
    pub fn uses_secret(&self, hash: &SecretHash) -> bool {
        self.current_secret()
            .is_some_and(|secret| secret.hash == *hash)
    }
}

/// How a `tls_client_auth` certificate names its client (RFC 8705 section 2.1.2): exactly one
/// of the subject or a subject alternative name.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateIdentity {
    /// An RFC 4514 distinguished name, compared attribute by attribute.
    SubjectDn(String),
    SanDns(String),
    SanUri(Url),
    SanIp(IpAddr),
    SanEmail(String),
}

/// Stored hashed only. After rotation the previous secret stays valid until it expires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientSecret {
    pub current: StoredSecret,
    pub previous: Option<StoredSecret>,
}

impl ClientSecret {
    #[must_use]
    pub const fn new(current: StoredSecret) -> Self {
        Self {
            current,
            previous: None,
        }
    }

    /// Replaces the current secret, keeping the old one valid until `grace_until`.
    #[must_use]
    pub fn rotate(self, next: StoredSecret, grace_until: Timestamp) -> Self {
        Self {
            current: next,
            previous: Some(StoredSecret {
                expires_at: Some(grace_until),
                ..self.current
            }),
        }
    }

    /// Secrets accepted at `now`, newest first.
    pub fn valid_at(&self, now: Timestamp) -> impl Iterator<Item = &StoredSecret> {
        [Some(&self.current), self.previous.as_ref()]
            .into_iter()
            .flatten()
            .filter(move |secret| secret.expires_at.is_none_or(|expires_at| now < expires_at))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSecret {
    pub hash: SecretHash,
    pub expires_at: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JwksSource {
    Url(Url),
    /// A JWK Set document.
    Inline(String),
}

#[cfg(test)]
mod tests {
    use crate::{TimeDelta, Timestamp};

    use super::*;

    fn stored(name: &str) -> StoredSecret {
        StoredSecret {
            hash: SecretHash::from_phc(format!("$sha256${name}")).unwrap(),
            expires_at: None,
        }
    }

    #[test]
    fn rotation_keeps_the_previous_secret_during_grace_period() {
        let t = |hour| Timestamp::UNIX_EPOCH + TimeDelta::hours(hour);
        let secret = ClientSecret::new(stored("old")).rotate(stored("new"), t(12));
        assert_eq!(secret.valid_at(t(11)).count(), 2);
        assert_eq!(
            secret
                .valid_at(t(13))
                .map(|s| s.hash.as_phc())
                .collect::<Vec<_>>(),
            ["$sha256$new"]
        );
    }
}
