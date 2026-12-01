use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::certificate::X509Certificate;
use crate::client::{NameIdFormat, SamlBinding};
use crate::realm::SignatureAlgorithm;
use crate::serde_util;

/// A SAML 2.0 identity provider, the realm its service provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlProviderConfig {
    /// The provider's entity ID; its responses and assertions name it as `Issuer`.
    pub entity_id: String,
    /// Where the realm sends authentication requests.
    pub single_sign_on: SamlService,
    /// Where the realm sends logout requests; none leaves the provider's session alone when the
    /// user logs out of the realm.
    #[serde(default)]
    pub single_logout: Option<SamlService>,
    /// The certificates of the keys the provider signs with.
    pub certificates: Vec<X509Certificate>,
    #[serde(default)]
    pub signatures: ProviderSignatures,
    #[serde(default)]
    pub requests: SignedRequests,
    /// The provider's assertions come encrypted for the realm; plain ones are refused.
    #[serde(default)]
    pub encrypted_assertions: bool,
    /// The `NameIDPolicy` format requests ask for; none asks for none.
    #[serde(default)]
    pub name_id: Option<NameIdFormat>,
    #[serde(default)]
    pub principal: SamlPrincipal,
    /// Requests ask the provider to authenticate the user again (`ForceAuthn`).
    #[serde(default)]
    pub force_authn: bool,
    /// Tolerated clock difference when checking the times in assertions.
    #[serde(default, with = "serde_util::secs")]
    pub clock_skew: Duration,
}

/// A service of the provider at one binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlService {
    pub url: Url,
    pub binding: SamlBinding,
}

impl SamlService {
    /// Whether browsers can be sent to the service: not with the `javascript`, `data`,
    /// `vbscript` or `file` scheme, which they would run or read where the realm is served.
    pub fn is_navigable(&self) -> bool {
        !crate::client::uris::runs_in_the_browser(&self.url)
    }
}

/// What of the provider's answer must be signed, by one of its certificates.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSignatures {
    /// The response, or else its assertion.
    #[default]
    ResponseOrAssertion,
    /// The assertion, whether or not the response is.
    Assertion,
    ResponseAndAssertion,
}

/// Whether the realm signs what it sends the provider.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SignedRequests {
    #[default]
    Unsigned,
    /// With the realm's key of `algorithm`, the realm's own when absent.
    Signed {
        #[serde(default)]
        algorithm: Option<SignatureAlgorithm>,
    },
}

/// Which part of an assertion names the user at the provider.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum SamlPrincipal {
    /// The subject's `NameID`; transient ones are refused.
    #[default]
    NameId,
    /// The first value of the attribute `name`.
    Attribute { name: String },
    /// The first value of the attribute whose `FriendlyName` is `name`.
    FriendlyName { name: String },
}
