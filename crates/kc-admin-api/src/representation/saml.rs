use kc_crypto::JwkParams;
use kc_crypto::x509::Certificate;
use kc_model::validation::{FieldPath, Refused, Validated, validated};
use kc_model::{
    Alias, AssertionCipher, AssertionEncryption, IdpInitiatedSso, Invalid, NameIdFormat,
    NameIdPolicy, RequestSigning, ResponseBinding, SamlEndpoints, SamlSettings, SignedParts,
    X509Certificate,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::{SigningAlgorithm, from_seconds, seconds, yes};
use crate::vocabulary::field;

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

/// A service's endpoints, one per binding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SamlEndpointsRepresentation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post: Option<Url>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect: Option<Url>,
}

/// Which `NameID` format responses use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "policy",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum NameIdPolicyRepresentation {
    /// The format the request asks for, `default` when it asks for none.
    Requested {
        #[serde(default)]
        default: NameIdFormat,
    },
    /// `format`, whatever the request asks for.
    Forced { format: NameIdFormat },
}

impl Default for NameIdPolicyRepresentation {
    fn default() -> Self {
        Self::Requested {
            default: NameIdFormat::default(),
        }
    }
}

/// Whether the provider's requests must be signed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "requirement",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum RequestSigningRepresentation {
    #[default]
    Optional,
    /// Signed with the key of one of `certificates` (standard base64 of the DER).
    Required { certificates: Vec<String> },
}

/// Whether assertions are encrypted for the provider.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "state",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum AssertionEncryptionRepresentation {
    #[default]
    Disabled,
    /// For the provider's RSA `certificate` (standard base64 of the DER), with AES-GCM.
    Enabled {
        certificate: String,
        #[serde(default)]
        method: AssertionCipher,
    },
}

/// Whether users may sign in to the provider from the realm without its request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "state",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum IdpInitiatedRepresentation {
    #[default]
    Disabled,
    /// At the realm's URL named `name`.
    Enabled {
        name: Alias,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay_state: Option<String>,
    },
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

impl From<&SamlEndpoints> for SamlEndpointsRepresentation {
    fn from(endpoints: &SamlEndpoints) -> Self {
        Self {
            post: endpoints.post.clone(),
            redirect: endpoints.redirect.clone(),
        }
    }
}

impl From<SamlEndpointsRepresentation> for SamlEndpoints {
    fn from(endpoints: SamlEndpointsRepresentation) -> Self {
        Self {
            post: endpoints.post,
            redirect: endpoints.redirect,
        }
    }
}

impl SamlRepresentation {
    /// The settings, refused at `saml.*` for certificates that do not parse, an encryption
    /// certificate without an RSA key, required signatures without certificates, and an
    /// assertion lifespan of zero.
    pub(crate) fn settings(self) -> Validated<SamlSettings> {
        let at = FieldPath::member(field::SAML);
        let requests = match self.requests {
            RequestSigningRepresentation::Optional => Ok(RequestSigning::Optional),
            RequestSigningRepresentation::Required { certificates } => {
                let path = at.at(field::REQUESTS).at(field::CERTIFICATES);
                let empty = certificates
                    .is_empty()
                    .then(|| Refused::new(path.clone(), Invalid::Empty));
                let certificates: Vec<String> =
                    certificates.iter().map(|text| compact(text)).collect();
                let refused: Vec<Refused> = certificates
                    .iter()
                    .enumerate()
                    .filter_map(|(index, certificate)| {
                        parsed(certificate, &path.index(index)).err()
                    })
                    .chain(empty)
                    .collect();
                validated(
                    RequestSigning::Required {
                        certificates: certificates.into_iter().map(X509Certificate::new).collect(),
                    },
                    refused,
                )
            }
        };
        let encryption = match self.encryption {
            AssertionEncryptionRepresentation::Disabled => Ok(AssertionEncryption::Disabled),
            AssertionEncryptionRepresentation::Enabled {
                certificate,
                method,
            } => {
                let certificate = compact(&certificate);
                let path = at.at(field::ENCRYPTION).at(field::CERTIFICATE);
                parsed(&certificate, &path)
                    .and_then(|parsed| match parsed.public_jwk().map(|jwk| jwk.params) {
                        Ok(JwkParams::Rsa { .. }) => Ok(()),
                        _ => Err(Refused::new(path.clone(), Invalid::Unsupported)),
                    })
                    .map(|()| AssertionEncryption::Enabled {
                        certificate: X509Certificate::new(certificate),
                        method,
                    })
                    .map_err(|refused| vec![refused])
            }
        };
        let lifespan = self
            .assertion_lifespan_seconds
            .filter(|seconds| *seconds == 0)
            .map(|_| Refused::new(at.at(field::ASSERTION_LIFESPAN), Invalid::NotPositive));
        let (requests, encryption) = match (requests, encryption) {
            (Ok(requests), Ok(encryption)) => (requests, encryption),
            (requests, encryption) => {
                return Err(requests
                    .err()
                    .into_iter()
                    .flatten()
                    .chain(encryption.err().into_iter().flatten())
                    .chain(lifespan)
                    .collect());
            }
        };
        validated(
            SamlSettings {
                assertion_consumers: self.assertion_consumers.into(),
                logout: self.logout.into(),
                name_id: match self.name_id {
                    NameIdPolicyRepresentation::Requested { default } => {
                        NameIdPolicy::Requested { default }
                    }
                    NameIdPolicyRepresentation::Forced { format } => {
                        NameIdPolicy::Forced { format }
                    }
                },
                signed: self.signed,
                signature_algorithm: self.signature_algorithm.map(Into::into),
                requests,
                encryption,
                binding: self.binding,
                authn_statement: self.authn_statement,
                one_time_use: self.one_time_use,
                idp_initiated: match self.idp_initiated {
                    IdpInitiatedRepresentation::Disabled => IdpInitiatedSso::Disabled,
                    IdpInitiatedRepresentation::Enabled { name, relay_state } => {
                        IdpInitiatedSso::Enabled { name, relay_state }
                    }
                },
                assertion_lifespan: self.assertion_lifespan_seconds.map(from_seconds),
            },
            lifespan,
        )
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
