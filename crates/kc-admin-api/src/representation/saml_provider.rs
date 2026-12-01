use std::time::Duration;

use kc_model::validation::{FieldPath, Refused, Rule, Validated, validated};
use kc_model::{
    Invalid, NameIdFormat, ProviderSignatures, SamlBinding, SamlPrincipal, SamlProviderConfig,
    SamlService, SignedRequests, X509Certificate,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use url::Url;

use super::SigningAlgorithm;
use super::saml::{compact, parsed};
use crate::vocabulary::field;
use crate::vocabulary::limit::CLOCK_SKEW_SECONDS;

/// A SAML 2.0 identity provider; the realm is its service provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SamlProviderRepresentation {
    /// The provider's entity ID; its answers name it as `Issuer`.
    pub entity_id: String,
    /// Where the realm sends authentication requests.
    pub single_sign_on: SamlServiceRepresentation,
    /// Where the realm sends logout requests; unset leaves the provider's session alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single_logout: Option<SamlServiceRepresentation>,
    /// The certificates of the keys the provider signs with (standard base64 of the DER).
    pub certificates: Vec<String>,
    /// What the provider signs: `response_or_assertion`, `assertion` or
    /// `response_and_assertion`.
    #[serde(default)]
    pub signatures: ProviderSignatures,
    #[serde(default)]
    pub requests: SignedRequestsRepresentation,
    /// Assertions come encrypted for the realm; plain ones are refused.
    #[serde(default)]
    pub encrypted_assertions: bool,
    /// The name ID format requests ask for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_id: Option<NameIdFormat>,
    #[serde(default)]
    pub principal: SamlPrincipalRepresentation,
    /// Requests ask the provider to authenticate the user again.
    #[serde(default)]
    pub force_authn: bool,
    #[serde(default)]
    pub clock_skew_seconds: u64,
}

/// A service of the provider at one binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SamlServiceRepresentation {
    pub url: Url,
    /// `http_post` or `http_redirect`.
    pub binding: SamlBinding,
}

/// Whether the realm signs what it sends the provider.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "state",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum SignedRequestsRepresentation {
    #[default]
    Unsigned,
    /// With the realm's key of `algorithm`, the realm's own when unset.
    Signed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        algorithm: Option<SigningAlgorithm>,
    },
}

/// Which part of an assertion names the user at the provider.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "source",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum SamlPrincipalRepresentation {
    /// The subject's `NameID`.
    #[default]
    NameId,
    /// The first value of the attribute `name`.
    Attribute { name: String },
    /// The first value of the attribute whose `FriendlyName` is `name`.
    FriendlyName { name: String },
}

impl From<&SamlProviderConfig> for SamlProviderRepresentation {
    fn from(config: &SamlProviderConfig) -> Self {
        Self {
            entity_id: config.entity_id.clone(),
            single_sign_on: (&config.single_sign_on).into(),
            single_logout: config.single_logout.as_ref().map(Into::into),
            certificates: config
                .certificates
                .iter()
                .map(|certificate| certificate.as_str().to_owned())
                .collect(),
            signatures: config.signatures,
            requests: match config.requests {
                SignedRequests::Unsigned => SignedRequestsRepresentation::Unsigned,
                SignedRequests::Signed { algorithm } => SignedRequestsRepresentation::Signed {
                    algorithm: algorithm.map(Into::into),
                },
            },
            encrypted_assertions: config.encrypted_assertions,
            name_id: config.name_id,
            principal: match &config.principal {
                SamlPrincipal::NameId => SamlPrincipalRepresentation::NameId,
                SamlPrincipal::Attribute { name } => {
                    SamlPrincipalRepresentation::Attribute { name: name.clone() }
                }
                SamlPrincipal::FriendlyName { name } => {
                    SamlPrincipalRepresentation::FriendlyName { name: name.clone() }
                }
            },
            force_authn: config.force_authn,
            clock_skew_seconds: config.clock_skew.as_secs(),
        }
    }
}

impl From<&SamlService> for SamlServiceRepresentation {
    fn from(service: &SamlService) -> Self {
        Self {
            url: service.url.clone(),
            binding: service.binding,
        }
    }
}

impl From<SamlServiceRepresentation> for SamlService {
    fn from(service: SamlServiceRepresentation) -> Self {
        Self {
            url: service.url,
            binding: service.binding,
        }
    }
}

impl SamlProviderRepresentation {
    /// The provider's settings, refused at `at` for an empty entity ID, no certificates or ones
    /// that do not parse, an empty principal attribute, a clock skew beyond the limit, and a
    /// service URL browsers would run or read instead of navigating to.
    pub(super) fn settings(self, at: &FieldPath) -> Validated<SamlProviderConfig> {
        let certificates: Vec<String> = self
            .certificates
            .iter()
            .map(|certificate| compact(certificate))
            .collect();
        let path = at.at(field::CERTIFICATES);
        let entity_id = self
            .entity_id
            .trim()
            .is_empty()
            .then(|| Refused::new(at.at(field::ENTITY_ID), Invalid::Empty));
        let none = certificates
            .is_empty()
            .then(|| Refused::new(path.clone(), Invalid::Empty));
        let broken = certificates
            .iter()
            .enumerate()
            .filter_map(|(index, certificate)| parsed(certificate, &path.index(index)).err());
        let principal = match &self.principal {
            SamlPrincipalRepresentation::Attribute { name }
            | SamlPrincipalRepresentation::FriendlyName { name }
                if name.trim().is_empty() =>
            {
                Some(Refused::new(
                    at.at(field::PRINCIPAL).at(field::NAME),
                    Invalid::Empty,
                ))
            }
            _ => None,
        };
        let skew = CLOCK_SKEW_SECONDS.refused(
            &self.clock_skew_seconds,
            at.at(field::CLOCK_SKEW_SECONDS),
            |broken| Invalid::OutOfRange {
                min: 0,
                max: broken.limit(),
            },
        );
        let single_sign_on: SamlService = self.single_sign_on.into();
        let single_logout: Option<SamlService> = self.single_logout.map(Into::into);
        let scripts = [
            (field::SINGLE_SIGN_ON, Some(&single_sign_on)),
            (field::SINGLE_LOGOUT, single_logout.as_ref()),
        ]
        .into_iter()
        .filter(|(_, service)| service.is_some_and(|service| !service.is_navigable()))
        .map(|(name, _)| Refused::new(at.at(name).at(field::URL), Invalid::Unsupported));
        let refusals: Vec<Refused> = entity_id
            .into_iter()
            .chain(scripts)
            .chain(none)
            .chain(broken)
            .chain(principal)
            .chain(skew)
            .collect();
        validated(
            SamlProviderConfig {
                entity_id: self.entity_id,
                single_sign_on,
                single_logout,
                certificates: certificates.into_iter().map(X509Certificate::new).collect(),
                signatures: self.signatures,
                requests: match self.requests {
                    SignedRequestsRepresentation::Unsigned => SignedRequests::Unsigned,
                    SignedRequestsRepresentation::Signed { algorithm } => SignedRequests::Signed {
                        algorithm: algorithm.map(Into::into),
                    },
                },
                encrypted_assertions: self.encrypted_assertions,
                name_id: self.name_id,
                principal: match self.principal {
                    SamlPrincipalRepresentation::NameId => SamlPrincipal::NameId,
                    SamlPrincipalRepresentation::Attribute { name } => {
                        SamlPrincipal::Attribute { name }
                    }
                    SamlPrincipalRepresentation::FriendlyName { name } => {
                        SamlPrincipal::FriendlyName { name }
                    }
                },
                force_authn: self.force_authn,
                clock_skew: Duration::from_secs(self.clock_skew_seconds),
            },
            refusals,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(url: &str) -> SamlServiceRepresentation {
        SamlServiceRepresentation {
            url: Url::parse(url).unwrap(),
            binding: SamlBinding::HttpPost,
        }
    }

    fn provider(single_sign_on: &str, single_logout: Option<&str>) -> SamlProviderRepresentation {
        serde_json::from_value(serde_json::json!({
            "entityId": "https://idp.example/saml",
            "singleSignOn": service(single_sign_on),
            "singleLogout": single_logout.map(service),
            "certificates": [],
        }))
        .unwrap()
    }

    fn refused_at(provider: SamlProviderRepresentation) -> Vec<String> {
        let at = FieldPath::member(field::CONFIG);
        provider
            .settings(&at)
            .err()
            .into_iter()
            .flatten()
            .map(|refused| refused.at().to_string())
            .collect()
    }

    #[test]
    fn script_scheme_endpoints_are_refused() {
        const WEB: &str = "https://idp.example/sso";
        for script in [
            "javascript:alert(1)",
            "data:text/html,x",
            "file:///etc/passwd",
        ] {
            let sign_on = refused_at(provider(script, None));
            assert!(
                sign_on.iter().any(|at| at.contains("singleSignOn.url")),
                "{script}: {sign_on:?}"
            );
            let logout = refused_at(provider(WEB, Some(script)));
            assert!(
                logout.iter().any(|at| at.contains("singleLogout.url")),
                "{script}: {logout:?}"
            );
        }
        let web = refused_at(provider(WEB, Some("http://idp.test/slo")));
        assert!(!web.iter().any(|at| at.contains(".url")), "{web:?}");
    }
}
