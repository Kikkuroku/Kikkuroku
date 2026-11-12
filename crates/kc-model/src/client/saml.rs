use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::certificate::X509Certificate;
use crate::error::ValidationError;
use crate::names::Alias;
use crate::realm::SignatureAlgorithm;
use crate::serde_util;
use crate::vocabulary::saml;

const ASSERTION_CONSUMERS_FIELD: &str = "assertion consumers";
const AUTHENTICATION_FIELD: &str = "authentication";
const LOGOUT_FIELD: &str = "logout";

/// How the realm serves a SAML 2.0 service provider. The client's `client_id` is the
/// provider's entity ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlSettings {
    /// Where the browser takes responses (`AssertionConsumerService`); authentication
    /// requests may name only these.
    pub assertion_consumers: SamlEndpoints,
    /// Where the browser goes to log out at the provider (`SingleLogoutService`); without one
    /// the provider is not told.
    #[serde(default)]
    pub logout: SamlEndpoints,
    #[serde(default)]
    pub name_id: NameIdPolicy,
    #[serde(default)]
    pub signed: SignedParts,
    /// Signs responses and assertions; the realm's algorithm when absent.
    #[serde(default)]
    pub signature_algorithm: Option<SignatureAlgorithm>,
    #[serde(default)]
    pub requests: RequestSigning,
    #[serde(default)]
    pub encryption: AssertionEncryption,
    #[serde(default)]
    pub binding: ResponseBinding,
    /// Assertions carry an `AuthnStatement`.
    #[serde(default = "included")]
    pub authn_statement: bool,
    /// Assertions carry the `OneTimeUse` condition.
    #[serde(default)]
    pub one_time_use: bool,
    #[serde(default)]
    pub idp_initiated: IdpInitiatedSso,
    /// How long assertions are valid; the realm's access token lifespan when absent.
    #[serde(default, with = "serde_util::option_secs")]
    pub assertion_lifespan: Option<Duration>,
}

const fn included() -> bool {
    true
}

impl SamlSettings {
    /// Settings for a provider taking responses at `assertion_consumer` over HTTP-POST.
    #[must_use]
    pub fn new(assertion_consumer: Url) -> Self {
        Self {
            assertion_consumers: SamlEndpoints {
                post: Some(assertion_consumer),
                redirect: None,
            },
            logout: SamlEndpoints::default(),
            name_id: NameIdPolicy::default(),
            signed: SignedParts::default(),
            signature_algorithm: None,
            requests: RequestSigning::default(),
            encryption: AssertionEncryption::default(),
            binding: ResponseBinding::default(),
            authn_statement: true,
            one_time_use: false,
            idp_initiated: IdpInitiatedSso::default(),
            assertion_lifespan: None,
        }
    }

    /// The name the provider's IdP-initiated logins go by, when it takes them.
    pub fn idp_initiated_name(&self) -> Option<&Alias> {
        match &self.idp_initiated {
            IdpInitiatedSso::Enabled { name, .. } => Some(name),
            IdpInitiatedSso::Disabled => None,
        }
    }

    /// A provider needs an assertion consumer and does not authenticate as a client.
    pub(crate) fn validate(&self, public_client: bool) -> Result<(), ValidationError> {
        super::uris::navigable(ASSERTION_CONSUMERS_FIELD, self.assertion_consumers.urls())?;
        super::uris::navigable(LOGOUT_FIELD, self.logout.urls())?;
        if self.assertion_consumers.is_empty() {
            Err(ValidationError::malformed(
                ASSERTION_CONSUMERS_FIELD,
                "a service provider needs an assertion consumer endpoint",
            ))
        } else if !public_client {
            Err(ValidationError::malformed(
                AUTHENTICATION_FIELD,
                "service providers do not authenticate as clients",
            ))
        } else {
            Ok(())
        }
    }
}

/// A provider's endpoints of one service, one per binding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlEndpoints {
    pub post: Option<Url>,
    pub redirect: Option<Url>,
}

impl SamlEndpoints {
    pub fn is_empty(&self) -> bool {
        self.post.is_none() && self.redirect.is_none()
    }

    pub fn urls(&self) -> impl Iterator<Item = &Url> {
        self.post.iter().chain(&self.redirect)
    }

    /// The endpoint of `binding`.
    pub fn of(&self, binding: SamlBinding) -> Option<&Url> {
        match binding {
            SamlBinding::HttpPost => self.post.as_ref(),
            SamlBinding::HttpRedirect => self.redirect.as_ref(),
        }
    }
}

/// How SAML messages travel through the browser. SOAP and the artifact binding are not
/// supported.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SamlBinding {
    HttpPost,
    HttpRedirect,
}

impl SamlBinding {
    pub const ALL: [Self; 2] = [Self::HttpPost, Self::HttpRedirect];

    pub const fn uri(self) -> &'static str {
        match self {
            Self::HttpPost => saml::binding::HTTP_POST,
            Self::HttpRedirect => saml::binding::HTTP_REDIRECT,
        }
    }

    pub fn parse(uri: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|binding| binding.uri() == uri)
    }
}

/// How a response's `NameID` names the user.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameIdFormat {
    /// The username.
    #[default]
    Unspecified,
    EmailAddress,
    /// An identifier for this provider alone, the same in every response.
    Persistent,
    /// A new identifier in every response.
    Transient,
}

impl NameIdFormat {
    pub const ALL: [Self; 4] = [
        Self::Unspecified,
        Self::EmailAddress,
        Self::Persistent,
        Self::Transient,
    ];

    pub const fn uri(self) -> &'static str {
        match self {
            Self::Unspecified => saml::name_id::UNSPECIFIED,
            Self::EmailAddress => saml::name_id::EMAIL_ADDRESS,
            Self::Persistent => saml::name_id::PERSISTENT,
            Self::Transient => saml::name_id::TRANSIENT,
        }
    }

    pub fn parse(uri: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|format| format.uri() == uri)
    }
}

/// Which `NameID` format a response uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "policy", rename_all = "snake_case")]
pub enum NameIdPolicy {
    /// The format the request asks for, `default` when it asks for none.
    Requested { default: NameIdFormat },
    /// `format`, whatever the request asks for.
    Forced { format: NameIdFormat },
}

impl Default for NameIdPolicy {
    fn default() -> Self {
        Self::Requested {
            default: NameIdFormat::default(),
        }
    }
}

/// What the realm signs in its responses; something always is.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignedParts {
    /// The response, covering its assertions.
    #[default]
    Response,
    Assertions,
    ResponseAndAssertions,
}

impl SignedParts {
    pub const fn signs_response(self) -> bool {
        matches!(self, Self::Response | Self::ResponseAndAssertions)
    }

    pub const fn signs_assertions(self) -> bool {
        matches!(self, Self::Assertions | Self::ResponseAndAssertions)
    }
}

/// Whether the provider's authentication and logout requests must be signed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "requirement", rename_all = "snake_case")]
pub enum RequestSigning {
    /// Unsigned requests are taken.
    #[default]
    Optional,
    /// Requests are signed with the key of one of these certificates.
    Required { certificates: Vec<X509Certificate> },
}

/// Whether the realm encrypts the assertions it sends the provider.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AssertionEncryption {
    #[default]
    Disabled,
    /// For the holder of the private key of `certificate`, an RSA certificate.
    Enabled {
        certificate: X509Certificate,
        #[serde(default)]
        method: AssertionCipher,
    },
}

/// How encrypted assertions are encrypted: AES-GCM, the key encrypted with RSA-OAEP.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionCipher {
    Aes128Gcm,
    Aes192Gcm,
    #[default]
    Aes256Gcm,
}

/// The binding responses travel by.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseBinding {
    /// HTTP-POST, whatever the request asked for.
    #[default]
    Post,
    /// The binding the request asked for.
    Requested,
}

/// Whether users may sign in to the provider from the realm without a request from it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum IdpInitiatedSso {
    #[default]
    Disabled,
    /// At the realm's URL named `name`, with `relay_state` for the provider.
    Enabled {
        name: Alias,
        #[serde(default)]
        relay_state: Option<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{Client, ClientAuthentication, ClientSecret, StoredSecret};
    use crate::context::TenantContext;
    use crate::ids::{ClientId, RealmId, TenantId};
    use crate::names::ClientIdentifier;
    use crate::secret::SecretHash;

    const ACS: &str = "https://sp.example/acs";

    fn provider(settings: SamlSettings) -> Client {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        Client::new(
            ClientId::generate(),
            realm,
            ClientIdentifier::parse("https://sp.example/metadata").unwrap(),
        )
        .with_saml(settings)
    }

    #[test]
    fn providers_need_an_assertion_consumer_and_no_credentials() {
        let settings = SamlSettings::new(Url::parse(ACS).unwrap());
        let client = provider(settings.clone());
        assert!(client.validate().is_ok());
        assert_eq!(client.saml(), Some(&settings));
        assert!(client.oidc().is_none());
        let without_consumer = provider(SamlSettings {
            assertion_consumers: SamlEndpoints::default(),
            ..settings
        });
        assert!(without_consumer.validate().is_err());
        let with_secret = client.with_authentication(ClientAuthentication::ClientSecret(
            ClientSecret::new(StoredSecret {
                hash: SecretHash::from_phc("$sha256$x".to_owned()).unwrap(),
                expires_at: None,
            }),
        ));
        assert!(with_secret.validate().is_err());
    }

    #[test]
    fn identifiers_parse_back() {
        for format in NameIdFormat::ALL {
            assert_eq!(NameIdFormat::parse(format.uri()), Some(format));
        }
        for binding in SamlBinding::ALL {
            assert_eq!(SamlBinding::parse(binding.uri()), Some(binding));
        }
        assert_eq!(
            SamlBinding::parse("urn:oasis:names:tc:SAML:2.0:bindings:SOAP"),
            None
        );
    }
}
