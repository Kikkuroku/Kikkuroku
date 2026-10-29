use kc_crypto::JwkParams;
use kc_crypto::x509::Certificate;
use kc_model::{
    AssertionCipher, AssertionEncryption, ClientIdentifier, NameIdFormat, NameIdPolicy,
    RequestSigning, SamlBinding, SamlEndpoints, SamlSettings, SignedParts, X509Certificate,
};
use kc_xmlsec::vocabulary::{DSIG_NAMESPACE, dsig};
use kc_xmlsec::{DataEncryption, Document, Element};
use url::Url;

use crate::error::{SamlError, SamlResult};
use crate::vocabulary::{METADATA_NAMESPACE, PROTOCOL_NAMESPACE, TRUE, md};

/// A service provider as its metadata describes it (SAML Metadata 2.0 section 2.4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceProvider {
    pub entity_id: ClientIdentifier,
    pub settings: SamlSettings,
}

impl ServiceProvider {
    /// The provider of `metadata`, an `md:EntityDescriptor` or an `md:EntitiesDescriptor` with
    /// exactly one. Its first `md:SPSSODescriptor` for SAML 2.0 gives the settings:
    ///
    /// - assertion consumers and logout endpoints over HTTP-POST and HTTP-Redirect, for each
    ///   binding the default endpoint (SAML Metadata 2.0 section 2.2.3);
    /// - the first name ID format it lists that the realm supports, as the default;
    /// - signed assertions besides the signed response when it wants them
    ///   (`WantAssertionsSigned`);
    /// - signed requests required, with the certificates of its signing keys (`use` absent or
    ///   `signing`), when it signs them (`AuthnRequestsSigned`);
    /// - encrypted assertions for its first `use="encryption"` key, with the first AES-GCM
    ///   method it lists.
    ///
    /// Refused as `Malformed` for metadata of more or less than one entity, without an entity
    /// ID that is a client ID or a SAML 2.0 service provider role, with endpoints without valid
    /// locations, certificates that do not parse, or signed requests without signing keys;
    /// refused as `Unsupported` without an assertion consumer over HTTP-POST or HTTP-Redirect,
    /// with keys given other than as X.509 certificates, or with a non-RSA encryption key.
    pub fn from_metadata(metadata: &Document) -> SamlResult<Self> {
        let entity = entity(metadata.root())?;
        let entity_id = entity
            .attribute(None, md::ENTITY_ID)
            .ok_or_else(|| SamlError::malformed("the entity has no entityID"))
            .and_then(|id| {
                ClientIdentifier::parse(id).map_err(|err| SamlError::malformed(err.to_string()))
            })?;
        let role = children(entity, METADATA_NAMESPACE, md::SP_SSO_DESCRIPTOR)
            .find(|role| supports_saml2(role))
            .ok_or_else(|| SamlError::malformed("the entity has no SAML 2.0 service provider"))?;
        let assertion_consumers = endpoints(role, md::ASSERTION_CONSUMER_SERVICE)?;
        let consumer = assertion_consumers
            .post
            .clone()
            .or_else(|| assertion_consumers.redirect.clone())
            .ok_or_else(|| {
                SamlError::unsupported("no assertion consumer over HTTP-POST or HTTP-Redirect")
            })?;
        let keys = children(role, METADATA_NAMESPACE, md::KEY_DESCRIPTOR)
            .map(Key::read)
            .collect::<SamlResult<Vec<_>>>()?;
        Ok(Self {
            entity_id,
            settings: SamlSettings {
                assertion_consumers,
                logout: endpoints(role, md::SINGLE_LOGOUT_SERVICE)?,
                name_id: name_id(role),
                signed: if flag(role, md::WANT_ASSERTIONS_SIGNED) {
                    SignedParts::ResponseAndAssertions
                } else {
                    SignedParts::Response
                },
                requests: requests(role, &keys)?,
                encryption: encryption(&keys)?,
                ..SamlSettings::new(consumer)
            },
        })
    }
}

/// What a key is for (`use`); both when unsaid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyUse {
    Signing,
    Encryption,
    Both,
}

/// A key of the provider, by its certificate.
struct Key<'a> {
    usage: KeyUse,
    certificate: Certificate,
    descriptor: &'a Element,
}

impl<'a> Key<'a> {
    /// The first certificate of `descriptor`'s `ds:KeyInfo`.
    fn read(descriptor: &'a Element) -> SamlResult<Self> {
        let usage = match descriptor.attribute(None, md::USE) {
            None => Ok(KeyUse::Both),
            Some(md::SIGNING) => Ok(KeyUse::Signing),
            Some(md::ENCRYPTION) => Ok(KeyUse::Encryption),
            Some(other) => Err(SamlError::malformed(format!("a key for {other}"))),
        }?;
        let encoded = children(descriptor, DSIG_NAMESPACE, dsig::KEY_INFO)
            .flat_map(|info| children(info, DSIG_NAMESPACE, dsig::X509_DATA))
            .flat_map(|data| children(data, DSIG_NAMESPACE, dsig::X509_CERTIFICATE))
            .map(|certificate| compact(&certificate.text()))
            .next()
            .ok_or_else(|| SamlError::unsupported("a key without an X.509 certificate"))?;
        let certificate = Certificate::from_base64(&encoded)
            .map_err(|err| SamlError::malformed(format!("a key certificate: {err}")))?;
        Ok(Self {
            usage,
            certificate,
            descriptor,
        })
    }

    fn signs(&self) -> bool {
        matches!(self.usage, KeyUse::Signing | KeyUse::Both)
    }

    fn stored(&self) -> X509Certificate {
        X509Certificate::new(self.certificate.to_base64())
    }
}

/// The one entity of `root`.
fn entity(root: &Element) -> SamlResult<&Element> {
    let entities: Vec<&Element> = if root
        .name()
        .is(Some(METADATA_NAMESPACE), md::ENTITIES_DESCRIPTOR)
    {
        root.child_elements()
            .filter(|child| {
                child.name().namespace() == Some(METADATA_NAMESPACE)
                    && [md::ENTITY_DESCRIPTOR, md::ENTITIES_DESCRIPTOR]
                        .contains(&child.name().local())
            })
            .collect()
    } else {
        vec![root]
    };
    match entities[..] {
        [entity]
            if entity
                .name()
                .is(Some(METADATA_NAMESPACE), md::ENTITY_DESCRIPTOR) =>
        {
            Ok(entity)
        }
        _ => Err(SamlError::malformed(
            "metadata of exactly one entity is expected",
        )),
    }
}

fn supports_saml2(role: &Element) -> bool {
    role.attribute(None, md::PROTOCOL_SUPPORT)
        .is_some_and(|protocols| {
            protocols
                .split_ascii_whitespace()
                .any(|protocol| protocol == PROTOCOL_NAMESPACE)
        })
}

/// The default `local` endpoint of each supported binding.
fn endpoints(role: &Element, local: &str) -> SamlResult<SamlEndpoints> {
    let location = |binding: SamlBinding| -> SamlResult<Option<Url>> {
        let candidates: Vec<&Element> = children(role, METADATA_NAMESPACE, local)
            .filter(|endpoint| endpoint.attribute(None, md::BINDING) == Some(binding.uri()))
            .collect();
        candidates
            .iter()
            .find(|endpoint| flag(endpoint, md::IS_DEFAULT))
            .or_else(|| {
                candidates
                    .iter()
                    .find(|endpoint| endpoint.attribute(None, md::IS_DEFAULT).is_none())
            })
            .or_else(|| candidates.first())
            .map(|endpoint| {
                endpoint
                    .attribute(None, md::LOCATION)
                    .ok_or_else(|| SamlError::malformed(format!("a {local} without a Location")))
                    .and_then(|location| {
                        Url::parse(location).map_err(|err| {
                            SamlError::malformed(format!("the Location of a {local}: {err}"))
                        })
                    })
            })
            .transpose()
    };
    Ok(SamlEndpoints {
        post: location(SamlBinding::HttpPost)?,
        redirect: location(SamlBinding::HttpRedirect)?,
    })
}

fn name_id(role: &Element) -> NameIdPolicy {
    children(role, METADATA_NAMESPACE, md::NAME_ID_FORMAT)
        .find_map(|format| NameIdFormat::parse(format.text().trim()))
        .map_or_else(NameIdPolicy::default, |default| NameIdPolicy::Requested {
            default,
        })
}

fn requests(role: &Element, keys: &[Key<'_>]) -> SamlResult<RequestSigning> {
    if !flag(role, md::AUTHN_REQUESTS_SIGNED) {
        return Ok(RequestSigning::Optional);
    }
    let certificates: Vec<X509Certificate> = keys
        .iter()
        .filter(|key| key.signs())
        .map(Key::stored)
        .collect();
    if certificates.is_empty() {
        Err(SamlError::malformed(
            "requests are signed, but no signing key is given",
        ))
    } else {
        Ok(RequestSigning::Required { certificates })
    }
}

fn encryption(keys: &[Key<'_>]) -> SamlResult<AssertionEncryption> {
    keys.iter()
        .find(|key| key.usage == KeyUse::Encryption)
        .map_or(Ok(AssertionEncryption::Disabled), |key| {
            match key.certificate.public_jwk().map(|jwk| jwk.params) {
                Ok(JwkParams::Rsa { .. }) => Ok(AssertionEncryption::Enabled {
                    certificate: key.stored(),
                    method: cipher(key.descriptor),
                }),
                _ => Err(SamlError::unsupported(
                    "the encryption key is not an RSA key",
                )),
            }
        })
}

/// The first AES-GCM method `descriptor` lists, or the default one.
fn cipher(descriptor: &Element) -> AssertionCipher {
    children(descriptor, METADATA_NAMESPACE, md::ENCRYPTION_METHOD)
        .filter_map(|method| method.attribute(None, md::ALGORITHM))
        .find_map(DataEncryption::parse)
        .map_or_else(AssertionCipher::default, |method| match method {
            DataEncryption::Aes128Gcm => AssertionCipher::Aes128Gcm,
            DataEncryption::Aes192Gcm => AssertionCipher::Aes192Gcm,
            DataEncryption::Aes256Gcm => AssertionCipher::Aes256Gcm,
        })
}

fn children<'a>(
    element: &'a Element,
    namespace: &'a str,
    local: &'a str,
) -> impl Iterator<Item = &'a Element> + 'a {
    element
        .child_elements()
        .filter(move |child| child.name().is(Some(namespace), local))
}

/// Whether `element`'s attribute `name` is true.
fn flag(element: &Element, name: &str) -> bool {
    element
        .attribute(None, name)
        .is_some_and(|value| TRUE.contains(&value.trim()))
}

/// `text` without whitespace, as base64 in XML often is wrapped.
fn compact(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect()
}
