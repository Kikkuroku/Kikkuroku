use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::certificate::X509Certificate;
use crate::names::DomainName;
use crate::serde_util;

const DEFAULT_RELYING_PARTY_NAME: &str = "Kikkuroku";

/// WebAuthn registration policy. `None` values mean "let the browser decide".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnPolicy {
    pub relying_party_name: String,
    /// Defaults to the host of the server URL.
    pub relying_party_id: Option<DomainName>,
    pub algorithms: Vec<CoseAlgorithm>,
    pub attestation: Option<AttestationConveyance>,
    pub authenticator_attachment: Option<AuthenticatorAttachment>,
    pub resident_key: Option<WebAuthnRequirement>,
    pub user_verification: Option<WebAuthnRequirement>,
    #[serde(with = "serde_util::option_secs")]
    pub timeout: Option<Duration>,
    pub avoid_same_authenticator: bool,
    /// Empty: any authenticator model.
    pub acceptable_aaguids: BTreeSet<Uuid>,
    /// The attestation roots of the acceptable models. `acceptable_aaguids` counts only for
    /// an authenticator whose attestation certificate one of them vouches for; without roots
    /// a policy with acceptable models registers nothing.
    #[serde(default)]
    pub attestation_roots: Vec<X509Certificate>,
    pub extra_origins: BTreeSet<Url>,
    pub sign_count_regression: SignCountRegression,
}

impl WebAuthnPolicy {
    #[must_use]
    pub fn passwordless() -> Self {
        Self {
            resident_key: Some(WebAuthnRequirement::Required),
            user_verification: Some(WebAuthnRequirement::Required),
            ..Self::default()
        }
    }
}

impl Default for WebAuthnPolicy {
    fn default() -> Self {
        Self {
            relying_party_name: DEFAULT_RELYING_PARTY_NAME.to_owned(),
            relying_party_id: None,
            algorithms: vec![CoseAlgorithm::Es256, CoseAlgorithm::Rs256],
            attestation: None,
            authenticator_attachment: None,
            resident_key: None,
            user_verification: None,
            timeout: None,
            avoid_same_authenticator: false,
            acceptable_aaguids: BTreeSet::new(),
            attestation_roots: Vec::new(),
            extra_origins: BTreeSet::new(),
            sign_count_regression: SignCountRegression::default(),
        }
    }
}

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CoseAlgorithm {
    #[serde(rename = "ES256")]
    Es256,
    #[serde(rename = "ES384")]
    Es384,
    #[serde(rename = "ES512")]
    Es512,
    #[serde(rename = "RS256")]
    Rs256,
    #[serde(rename = "PS256")]
    Ps256,
    #[serde(rename = "EdDSA")]
    EdDsa,
}

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AttestationConveyance {
    None,
    Indirect,
    Direct,
    Enterprise,
}

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthenticatorAttachment {
    Platform,
    CrossPlatform,
}

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebAuthnRequirement {
    Required,
    Preferred,
    Discouraged,
}

/// What a signature counter that did not increase means: authenticators with counters count
/// every signature, so a counter at or below the stored one hints at a cloned authenticator.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignCountRegression {
    /// The assertion is rejected.
    #[default]
    Reject,
    /// The assertion is accepted and the regression logged.
    Accept,
}
