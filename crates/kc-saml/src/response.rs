use chrono::{SecondsFormat, TimeDelta};
use kc_crypto::SigningKey;
use kc_crypto::x509::Certificate;
use kc_model::{
    AssertionEncryption, NameIdFormat, SamlBinding, SaturatingTime, SignedParts, Timestamp,
};
use kc_xmlsec::{Element, ElementBuilder, Placement, encrypt_element, sign_enveloped};
use url::Url;

use crate::attributes::MappedAttribute;
use crate::binding::MessageKind;
use crate::cipher::data_encryption;
use crate::error::{SamlError, SamlResult};
use crate::outgoing::{Outgoing, send};
use crate::status::Status;
use crate::vocabulary::{ASSERTION_NAMESPACE, PROTOCOL_NAMESPACE, VERSION, prefix, saml, samlp};

/// A response to a request (SAML Core 3.2.2): who answers what, where, with which status.
#[derive(Debug, Clone, Copy)]
pub struct Response<'a> {
    /// A fresh `xs:ID`.
    pub id: &'a str,
    /// The realm's entity ID.
    pub issuer: &'a str,
    pub destination: &'a Url,
    /// The request's `ID`; none for responses no request asked for.
    pub in_response_to: Option<&'a str>,
    pub issued_at: Timestamp,
    pub status: &'a Status,
}

/// What the realm asserts about a login (SAML Core 2.3.3) to the provider of a response.
#[derive(Debug, Clone, Copy)]
pub struct Assertion<'a> {
    /// A fresh `xs:ID`.
    pub id: &'a str,
    /// The provider's entity ID, the audience of the assertion.
    pub audience: &'a str,
    pub subject: &'a NameId,
    /// How long the assertion and its subject confirmation hold.
    pub lifespan: TimeDelta,
    pub one_time_use: bool,
    /// The authentication statement; none leaves it out.
    pub authentication: Option<&'a Authentication>,
    pub attributes: &'a [MappedAttribute],
}

/// The name a response gives its subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameId {
    pub format: NameIdFormat,
    pub value: String,
}

/// How and when the subject authenticated (`AuthnStatement`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authentication {
    pub at: Timestamp,
    /// The user session, which logout requests name.
    pub session_index: String,
    pub session_expires_at: Option<Timestamp>,
    /// The `AuthnContextClassRef` reached.
    pub context: String,
}

/// How the realm signs and encrypts what it sends a provider.
#[derive(Debug, Clone, Copy)]
pub struct Protection<'a> {
    pub signed: SignedParts,
    pub key: &'a SigningKey,
    pub encryption: &'a AssertionEncryption,
}

impl Response<'_> {
    /// This response with `assertion` and `relay_state`, to its destination by `binding`.
    /// The assertion is signed, then encrypted, as `protection` says; the response is signed
    /// as `protection` says, enveloped over HTTP-POST and in the query over HTTP-Redirect.
    pub fn send(
        &self,
        assertion: Option<&Assertion<'_>>,
        protection: &Protection<'_>,
        binding: SamlBinding,
        relay_state: Option<&str>,
    ) -> SamlResult<Outgoing> {
        let assertion = assertion
            .map(|assertion| self.protected(assertion, protection))
            .transpose()?;
        let message = assertion
            .into_iter()
            .fold(self.envelope(samlp::RESPONSE), ElementBuilder::with_element)
            .build();
        send(
            message,
            MessageKind::Response,
            self.destination,
            binding,
            relay_state,
            protection.signed.signs_response().then_some(protection.key),
        )
    }

    /// This response as the answer to a logout request (`LogoutResponse`, SAML Core 3.7.2)
    /// with `relay_state`, to its destination by `binding`, signed by `signer` when given.
    pub fn send_logout(
        &self,
        signer: Option<&SigningKey>,
        binding: SamlBinding,
        relay_state: Option<&str>,
    ) -> SamlResult<Outgoing> {
        send(
            self.envelope(samlp::LOGOUT_RESPONSE).build(),
            MessageKind::Response,
            self.destination,
            binding,
            relay_state,
            signer,
        )
    }

    /// The response `local` without assertions: its issuer and status.
    fn envelope(&self, local: &'static str) -> ElementBuilder {
        let status = match self.status {
            Status::Success => {
                protocol(samlp::STATUS_CODE).with_attribute(samlp::VALUE, self.status.uri())
            }
            Status::Failure { detail, .. } => protocol(samlp::STATUS_CODE)
                .with_attribute(samlp::VALUE, self.status.uri())
                .with_children(detail.map(|detail| {
                    protocol(samlp::STATUS_CODE).with_attribute(samlp::VALUE, detail.uri())
                })),
        };
        let message = match self.status {
            Status::Failure {
                message: Some(message),
                ..
            } => Some(protocol(samlp::STATUS_MESSAGE).with_text(message.clone())),
            _ => None,
        };
        protocol(local)
            .with_attribute(saml::ID, self.id)
            .with_attribute(saml::VERSION, VERSION)
            .with_attribute(saml::ISSUE_INSTANT, instant(self.issued_at))
            .with_attribute(samlp::DESTINATION, self.destination.as_str())
            .with_attribute_if(samlp::IN_RESPONSE_TO, self.in_response_to)
            .with_child(assertion_element(saml::ISSUER).with_text(self.issuer))
            .with_child(
                protocol(samlp::STATUS)
                    .with_child(status)
                    .with_children(message),
            )
    }

    /// `assertion` as this response carries it: signed and encrypted as `protection` says.
    fn protected(
        &self,
        assertion: &Assertion<'_>,
        protection: &Protection<'_>,
    ) -> SamlResult<Element> {
        let element = self.assertion(assertion);
        let signed = if protection.signed.signs_assertions() {
            sign_enveloped(
                &element,
                protection.key,
                protection.key.certificate(),
                ISSUER_FIRST,
            )
            .map_err(|err| SamlError::internal(err.to_string()))?
        } else {
            element
        };
        match protection.encryption {
            AssertionEncryption::Disabled => Ok(signed),
            AssertionEncryption::Enabled {
                certificate,
                method,
            } => {
                let recipient = Certificate::from_base64(certificate.as_str()).map_err(|err| {
                    SamlError::malformed(format!("the encryption certificate: {err}"))
                })?;
                encrypt_element(&signed, &recipient, data_encryption(*method))
                    .map(|encrypted| {
                        assertion_element(saml::ENCRYPTED_ASSERTION)
                            .with_element(encrypted)
                            .build()
                    })
                    .map_err(|err| SamlError::internal(err.to_string()))
            }
        }
    }

    fn assertion(&self, assertion: &Assertion<'_>) -> Element {
        let expires_at = instant(self.issued_at.saturating_add(assertion.lifespan));
        let subject = assertion_element(saml::SUBJECT)
            .with_child(
                assertion_element(saml::NAME_ID)
                    .with_attribute(saml::FORMAT, assertion.subject.format.uri())
                    .with_text(assertion.subject.value.clone()),
            )
            .with_child(
                assertion_element(saml::SUBJECT_CONFIRMATION)
                    .with_attribute(saml::METHOD, saml::BEARER)
                    .with_child(
                        assertion_element(saml::SUBJECT_CONFIRMATION_DATA)
                            .with_attribute_if(saml::IN_RESPONSE_TO, self.in_response_to)
                            .with_attribute(saml::NOT_ON_OR_AFTER, expires_at.clone())
                            .with_attribute(saml::RECIPIENT, self.destination.as_str()),
                    ),
            );
        let conditions = assertion_element(saml::CONDITIONS)
            .with_attribute(saml::NOT_BEFORE, instant(self.issued_at))
            .with_attribute(saml::NOT_ON_OR_AFTER, expires_at)
            .with_child(
                assertion_element(saml::AUDIENCE_RESTRICTION)
                    .with_child(assertion_element(saml::AUDIENCE).with_text(assertion.audience)),
            )
            .with_children(
                assertion
                    .one_time_use
                    .then(|| assertion_element(saml::ONE_TIME_USE)),
            );
        let statement = assertion.authentication.map(|authentication| {
            assertion_element(saml::AUTHN_STATEMENT)
                .with_attribute(saml::AUTHN_INSTANT, instant(authentication.at))
                .with_attribute(saml::SESSION_INDEX, authentication.session_index.clone())
                .with_attribute_if(
                    saml::SESSION_NOT_ON_OR_AFTER,
                    authentication.session_expires_at.map(instant).as_deref(),
                )
                .with_child(
                    assertion_element(saml::AUTHN_CONTEXT).with_child(
                        assertion_element(saml::AUTHN_CONTEXT_CLASS_REF)
                            .with_text(authentication.context.clone()),
                    ),
                )
        });
        let attributes = (!assertion.attributes.is_empty()).then(|| {
            assertion_element(saml::ATTRIBUTE_STATEMENT)
                .with_children(assertion.attributes.iter().map(attribute))
        });
        assertion_element(saml::ASSERTION)
            .with_attribute(saml::ID, assertion.id)
            .with_attribute(saml::VERSION, VERSION)
            .with_attribute(saml::ISSUE_INSTANT, instant(self.issued_at))
            .with_child(assertion_element(saml::ISSUER).with_text(self.issuer))
            .with_child(subject)
            .with_child(conditions)
            .with_children(statement)
            .with_children(attributes)
            .build()
    }
}

/// Where signatures go in responses and assertions: after their issuer.
pub(crate) const ISSUER_FIRST: Placement<'static> = Placement::AfterFirst {
    namespace: ASSERTION_NAMESPACE,
    local: saml::ISSUER,
};

fn attribute(mapped: &MappedAttribute) -> ElementBuilder {
    assertion_element(saml::ATTRIBUTE)
        .with_attribute(saml::NAME, mapped.attribute.name.clone())
        .with_attribute(saml::NAME_FORMAT, mapped.attribute.name_format.uri())
        .with_attribute_if(
            saml::FRIENDLY_NAME,
            mapped.attribute.friendly_name.as_deref(),
        )
        .with_children(
            mapped
                .values
                .iter()
                .map(|value| assertion_element(saml::ATTRIBUTE_VALUE).with_text(value.clone())),
        )
}

pub(crate) fn protocol(local: &'static str) -> ElementBuilder {
    ElementBuilder::new(PROTOCOL_NAMESPACE, prefix::SAMLP, local)
}

pub(crate) fn assertion_element(local: &'static str) -> ElementBuilder {
    ElementBuilder::new(ASSERTION_NAMESPACE, prefix::SAML, local)
}

/// `at` as an `xs:dateTime` in UTC.
pub(crate) fn instant(at: Timestamp) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}
