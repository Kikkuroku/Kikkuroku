use std::fmt;
use std::num::NonZeroU64;

use kc_model::Secret;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::{defaults, reference};

/// Where the `webhook` sink posts events, signed as Standard Webhooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WebhookConfig {
    /// Where events are posted.
    pub url: Url,
    /// The key events are signed with.
    #[serde(deserialize_with = "reference::secret")]
    #[schemars(extend("x-secret" = true))]
    pub secret: WebhookSecret,
    /// How each attempt is made.
    #[serde(default)]
    pub delivery: WebhookDeliveryConfig,
}

/// How one attempt posts an event; the event outbox job (`jobs.events`) retries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WebhookDeliveryConfig {
    /// Allows an `http` URL besides `https` (for development).
    pub allow_http: bool,
    /// Seconds the receiver has to answer one attempt.
    pub timeout_secs: NonZeroU64,
}

impl Default for WebhookDeliveryConfig {
    fn default() -> Self {
        Self {
            allow_http: false,
            timeout_secs: defaults::WEBHOOK_TIMEOUT_SECS,
        }
    }
}

/// The key events are signed with: `whsec_` and base64, as Standard Webhooks generate secrets,
/// or any other text, whose bytes are the key. `Debug` is redacted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct WebhookSecret {
    text: Secret,
    key: Vec<u8>,
}

impl WebhookSecret {
    pub fn key(&self) -> &[u8] {
        &self.key
    }
}

impl TryFrom<String> for WebhookSecret {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let key = match text.strip_prefix(WEBHOOK_SECRET_PREFIX) {
            Some(encoded) => kc_crypto::from_base64(encoded).map_err(|err| err.to_string())?,
            None => text.as_bytes().to_vec(),
        };
        if key.is_empty() {
            return Err(EMPTY_WEBHOOK_SECRET.to_owned());
        }
        Ok(Self {
            text: Secret::new(text),
            key,
        })
    }
}

impl From<WebhookSecret> for String {
    fn from(secret: WebhookSecret) -> Self {
        secret.text.expose().to_owned()
    }
}

impl fmt::Debug for WebhookSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("WebhookSecret").field(&self.text).finish()
    }
}

/// Before the base64 of a Standard Webhooks secret.
const WEBHOOK_SECRET_PREFIX: &str = "whsec_";
const EMPTY_WEBHOOK_SECRET: &str = "a webhook secret is not empty";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_secrets_are_standard_webhooks_secrets_or_plain_text() {
        const ENCODED: &str = "whsec_c2VjcmV0LWtleS1ieXRlcw==";
        const DECODED: &[u8] = b"secret-key-bytes";
        const PLAIN: &str = "plain-shared-secret";
        assert_eq!(
            WebhookSecret::try_from(ENCODED.to_owned()).unwrap().key(),
            DECODED
        );
        assert_eq!(
            WebhookSecret::try_from(PLAIN.to_owned()).unwrap().key(),
            PLAIN.as_bytes()
        );
        assert!(WebhookSecret::try_from("whsec_not base64!".to_owned()).is_err());
        assert!(WebhookSecret::try_from(String::new()).is_err());
        let shown = format!("{:?}", WebhookSecret::try_from(PLAIN.to_owned()).unwrap());
        assert!(!shown.contains(PLAIN), "{shown}");
    }
}
