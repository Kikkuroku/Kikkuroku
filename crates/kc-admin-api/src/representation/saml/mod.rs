mod choices;
mod settings;

use kc_crypto::x509::Certificate;
use kc_model::validation::{FieldPath, Refused};
use kc_model::{
    AssertionEncryption, IdpInitiatedSso, Invalid, NameIdPolicy, RequestSigning, ResponseBinding,
    SamlSettings, SignedParts,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{SigningAlgorithm, seconds, yes};

pub use self::choices::{
    AssertionEncryptionRepresentation, IdpInitiatedRepresentation, NameIdPolicyRepresentation,
    RequestSigningRepresentation, SamlEndpointsRepresentation,
};

/// A SAML 2.0 service provider; the client's `clientId` is its entity ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SamlRepresentation {
    /// Where the browser takes responses; authentication requests may name only these.
    pub assertion_consumers: SamlEndpointsRepresentation,
    /// Where the browser goes to log out at the provider.
    #[serde(default)]
    pub logout: SamlEndpointsRepresentation,
    #[serde(default)]
    pub name_id: NameIdPolicyRepresentation,
    /// What the realm signs: `response`, `assertions` or `response_and_assertions`.
    #[serde(default)]
    pub signed: SignedParts,
    /// `None`: the realm's algorithm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<SigningAlgorithm>,
    #[serde(default)]
    pub requests: RequestSigningRepresentation,
    #[serde(default)]
    pub encryption: AssertionEncryptionRepresentation,
    /// `post`: responses always over HTTP-POST; `requested`: as the request asked.
    #[serde(default)]
    pub binding: ResponseBinding,
    /// Assertions carry an `AuthnStatement`.
    #[serde(default = "yes")]
    pub authn_statement: bool,
    /// Assertions carry the `OneTimeUse` condition.
    #[serde(default)]
    pub one_time_use: bool,
    #[serde(default)]
    pub idp_initiated: IdpInitiatedRepresentation,
    /// `None`: the realm's access token lifespan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assertion_lifespan_seconds: Option<u64>,
}

impl From<&SamlSettings> for SamlRepresentation {
    fn from(settings: &SamlSettings) -> Self {
        Self {
            assertion_consumers: (&settings.assertion_consumers).into(),
            logout: (&settings.logout).into(),
            name_id: match settings.name_id {
                NameIdPolicy::Requested { default } => {
                    NameIdPolicyRepresentation::Requested { default }
                }
                NameIdPolicy::Forced { format } => NameIdPolicyRepresentation::Forced { format },
            },
            signed: settings.signed,
            signature_algorithm: settings.signature_algorithm.map(Into::into),
            requests: match &settings.requests {
                RequestSigning::Optional => RequestSigningRepresentation::Optional,
                RequestSigning::Required { certificates } => {
                    RequestSigningRepresentation::Required {
                        certificates: certificates
                            .iter()
                            .map(|certificate| certificate.as_str().to_owned())
                            .collect(),
                    }
                }
            },
            encryption: match &settings.encryption {
                AssertionEncryption::Disabled => AssertionEncryptionRepresentation::Disabled,
                AssertionEncryption::Enabled {
                    certificate,
                    method,
                } => AssertionEncryptionRepresentation::Enabled {
                    certificate: certificate.as_str().to_owned(),
                    method: *method,
                },
            },
            binding: settings.binding,
            authn_statement: settings.authn_statement,
            one_time_use: settings.one_time_use,
            idp_initiated: match &settings.idp_initiated {
                IdpInitiatedSso::Disabled => IdpInitiatedRepresentation::Disabled,
                IdpInitiatedSso::Enabled { name, relay_state } => {
                    IdpInitiatedRepresentation::Enabled {
                        name: name.clone(),
                        relay_state: relay_state.clone(),
                    }
                }
            },
            assertion_lifespan_seconds: settings.assertion_lifespan.map(seconds),
        }
    }
}

/// `text` without whitespace and line breaks.
pub(super) fn compact(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect()
}

/// `certificate` parsed, refused at `at` when it is not the base64 of one DER certificate.
pub(super) fn parsed(certificate: &str, at: &FieldPath) -> Result<Certificate, Refused> {
    Certificate::from_base64(certificate).map_err(|err| {
        Refused::new(
            at.clone(),
            Invalid::Malformed {
                reason: err.to_string(),
            },
        )
    })
}
