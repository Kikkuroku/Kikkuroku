use chrono::TimeDelta;
use kc_crypto::x509::Certificate;
use kc_crypto::{DecryptionKey, VerificationKey};
use kc_model::{ProviderSignatures, SaturatingTime, StringMap, Timestamp};
use kc_xmlsec::vocabulary::{DSIG_NAMESPACE, dsig};
use kc_xmlsec::{Document, Element, Limits, decrypt_element, verify_enveloped};

use crate::binding::{MessageKind, Received};
use crate::element::{child, children};
use crate::error::{SamlError, SamlResult};
use crate::request::instant;
use crate::response::NameId;
use crate::vocabulary::{
    ASSERTION_NAMESPACE, PROTOCOL_NAMESPACE, VERSION, broker_note, saml, samlp, status,
};

/// What a provider's response to the realm's authentication request must be (SAML Profiles
/// 4.1.4.3).
#[derive(Debug, Clone, Copy)]
pub struct ExpectedResponse<'a> {
    /// The provider's entity ID.
    pub issuer: &'a str,
    /// The realm's entity ID as service provider.
    pub audience: &'a str,
    /// Where the provider sent the response: the realm's assertion consumer.
    pub recipient: &'a str,
    /// The request's `ID`.
    pub in_response_to: &'a str,
    /// Of the keys the provider signs with.
    pub certificates: &'a [Certificate],
    pub signatures: ProviderSignatures,
    pub now: Timestamp,
    /// Tolerated clock difference.
    pub clock_skew: TimeDelta,
    /// The realm's keys the provider encrypts assertions for.
    pub decryption: &'a [DecryptionKey],
    /// Only encrypted assertions are taken.
    pub encrypted: bool,
}

/// The user a provider's assertion vouches for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertedUser {
    pub name_id: Option<AssertedName>,
    /// The provider's session, which its logout requests name.
    pub session_index: Option<String>,
    pub attributes: Vec<AssertedAttribute>,
}

/// The subject's `NameID`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertedName {
    /// The format's URI, as sent.
    pub format: Option<String>,
    pub name_qualifier: Option<String>,
    pub sp_name_qualifier: Option<String>,
    pub value: String,
}

impl AssertedName {
    /// The user session notes keeping this name.
    pub fn notes(&self) -> impl Iterator<Item = (String, String)> + '_ {
        [
            (broker_note::NAME_ID, Some(&self.value)),
            (broker_note::NAME_ID_FORMAT, self.format.as_ref()),
            (broker_note::NAME_QUALIFIER, self.name_qualifier.as_ref()),
            (
                broker_note::SP_NAME_QUALIFIER,
                self.sp_name_qualifier.as_ref(),
            ),
        ]
        .into_iter()
        .filter_map(|(note, value)| Some((note.to_owned(), value?.clone())))
    }

    /// The name the user session `notes` keep, when they keep one.
    pub fn from_notes(notes: &StringMap) -> Option<Self> {
        let note = |name: &str| notes.get(name).cloned();
        Some(Self {
            format: note(broker_note::NAME_ID_FORMAT),
            name_qualifier: note(broker_note::NAME_QUALIFIER),
            sp_name_qualifier: note(broker_note::SP_NAME_QUALIFIER),
            value: note(broker_note::NAME_ID)?,
        })
    }
}

impl From<&NameId> for AssertedName {
    fn from(name_id: &NameId) -> Self {
        Self {
            format: Some(name_id.format.uri().to_owned()),
            name_qualifier: None,
            sp_name_qualifier: None,
            value: name_id.value.clone(),
        }
    }
}

/// An attribute of the assertion with its values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertedAttribute {
    pub name: String,
    pub friendly_name: Option<String>,
    pub values: Vec<String>,
}

impl ExpectedResponse<'_> {
    /// The user of the response `received` carries, once it is this one:
    ///
    /// - a SAML 2.0 `Response` to the request, from the provider when it names its issuer, to
    ///   the recipient, which it names when it is signed;
    /// - with status Success (else refused as `Denied`);
    /// - with exactly one assertion, encrypted for one of the decryption keys when `encrypted`
    ///   asks for it;
    /// - signed as `signatures` asks by one of the certificates' keys, every signature present
    ///   verifying (else refused as `Signature`), the assertion's within its decrypted form;
    /// - whose assertion the provider issued, with a bearer subject confirmation for the
    ///   recipient, the request and a time not passed, and conditions naming the audience,
    ///   with times the clock skew allows.
    ///
    /// Anything else is refused as `Malformed`.
    pub fn asserted(&self, received: &Received) -> SamlResult<AssertedUser> {
        let response = received.document().root();
        if received.kind() != MessageKind::Response
            || !response
                .name()
                .is(Some(PROTOCOL_NAMESPACE), samlp::RESPONSE)
        {
            return Err(SamlError::malformed("not a response"));
        }
        if response.attribute(None, samlp::VERSION) != Some(VERSION) {
            return Err(SamlError::malformed("only SAML 2.0 responses are taken"));
        }
        match (
            response.attribute(None, samlp::DESTINATION),
            signed(response),
        ) {
            (Some(destination), _) if destination != self.recipient => Err(SamlError::malformed(
                "the response is for another destination",
            )),
            (None, true) => Err(SamlError::malformed(
                "a signed response names its destination",
            )),
            _ => Ok(()),
        }?;
        if response.attribute(None, samlp::IN_RESPONSE_TO) != Some(self.in_response_to) {
            return Err(SamlError::malformed("the response answers another request"));
        }
        if child(response, ASSERTION_NAMESPACE, saml::ISSUER)
            .is_some_and(|issuer| issuer.text().trim() != self.issuer)
        {
            return Err(SamlError::malformed("another provider issued the response"));
        }
        let code = child(response, PROTOCOL_NAMESPACE, samlp::STATUS)
            .and_then(|status| child(status, PROTOCOL_NAMESPACE, samlp::STATUS_CODE))
            .and_then(|code| code.attribute(None, samlp::VALUE))
            .ok_or_else(|| SamlError::malformed("the response has no status"))?;
        if code != status::SUCCESS {
            return Err(SamlError::denied(format!("the provider answered {code}")));
        }
        let plain: Vec<&Element> =
            children(response, ASSERTION_NAMESPACE, saml::ASSERTION).collect();
        let encrypted: Vec<&Element> =
            children(response, ASSERTION_NAMESPACE, saml::ENCRYPTED_ASSERTION).collect();
        let response_signed = self.verified(received.document(), response)?;
        match (&plain[..], &encrypted[..]) {
            ([_], []) if self.encrypted => Err(SamlError::malformed(
                "the provider's assertions come encrypted",
            )),
            ([assertion], []) => {
                let assertion_signed = self.verified(received.document(), assertion)?;
                self.given(response_signed, assertion_signed)?;
                self.checked(assertion)
            }
            ([], [container]) => {
                let decrypted = decrypt_element(container, self.decryption, &Limits::default())
                    .map_err(|_| {
                        SamlError::malformed(
                            "the encrypted assertion does not decrypt with the realm's keys",
                        )
                    })?;
                let assertion = decrypted.root();
                if !assertion
                    .name()
                    .is(Some(ASSERTION_NAMESPACE), saml::ASSERTION)
                {
                    return Err(SamlError::malformed(
                        "the encrypted element is no assertion",
                    ));
                }
                let assertion_signed = self.verified(&decrypted, assertion)?;
                self.given(response_signed, assertion_signed)?;
                self.checked(assertion)
            }
            _ => Err(SamlError::malformed(
                "a response carries exactly one assertion",
            )),
        }
    }

    /// Whether `element` of `document` is signed; refused when its signature does not verify
    /// with one of the provider's keys.
    fn verified(&self, document: &Document, element: &Element) -> SamlResult<bool> {
        if !signed(element) {
            return Ok(false);
        }
        let keys: Vec<&dyn VerificationKey> = self
            .certificates
            .iter()
            .map(|certificate| certificate as &dyn VerificationKey)
            .collect();
        verify_enveloped(document, element, &keys)
            .map(|_| true)
            .map_err(|err| SamlError::signature(err.to_string()))
    }

    /// Refused unless the signatures given are those the provider gives.
    fn given(&self, response_signed: bool, assertion_signed: bool) -> SamlResult<()> {
        let given = match self.signatures {
            ProviderSignatures::ResponseOrAssertion => response_signed || assertion_signed,
            ProviderSignatures::Assertion => assertion_signed,
            ProviderSignatures::ResponseAndAssertion => response_signed && assertion_signed,
        };
        if given {
            Ok(())
        } else {
            Err(SamlError::signature(
                "the answer lacks signatures the provider gives",
            ))
        }
    }

    /// The user of `assertion`, once its issuer, subject confirmation and conditions hold.
    fn checked(&self, assertion: &Element) -> SamlResult<AssertedUser> {
        if assertion.attribute(None, saml::VERSION) != Some(VERSION) {
            return Err(SamlError::malformed("only SAML 2.0 assertions are taken"));
        }
        if child(assertion, ASSERTION_NAMESPACE, saml::ISSUER)
            .map(|issuer| issuer.text().trim().to_owned())
            .as_deref()
            != Some(self.issuer)
        {
            return Err(SamlError::malformed(
                "another provider issued the assertion",
            ));
        }
        let subject = child(assertion, ASSERTION_NAMESPACE, saml::SUBJECT)
            .ok_or_else(|| SamlError::malformed("the assertion has no subject"))?;
        let confirmed = children(subject, ASSERTION_NAMESPACE, saml::SUBJECT_CONFIRMATION)
            .filter(|confirmation| confirmation.attribute(None, saml::METHOD) == Some(saml::BEARER))
            .filter_map(|confirmation| {
                child(
                    confirmation,
                    ASSERTION_NAMESPACE,
                    saml::SUBJECT_CONFIRMATION_DATA,
                )
            })
            .map(|data| self.confirms(data))
            .collect::<SamlResult<Vec<bool>>>()?
            .into_iter()
            .any(|confirms| confirms);
        if !confirmed {
            return Err(SamlError::malformed(
                "no bearer subject confirmation for the realm",
            ));
        }
        let conditions = child(assertion, ASSERTION_NAMESPACE, saml::CONDITIONS)
            .ok_or_else(|| SamlError::malformed("the assertion has no conditions"))?;
        self.in_time(conditions)?;
        let restrictions: Vec<&Element> =
            children(conditions, ASSERTION_NAMESPACE, saml::AUDIENCE_RESTRICTION).collect();
        let addressed = !restrictions.is_empty()
            && restrictions.iter().all(|restriction| {
                children(restriction, ASSERTION_NAMESPACE, saml::AUDIENCE)
                    .any(|audience| audience.text().trim() == self.audience)
            });
        if !addressed {
            return Err(SamlError::malformed(
                "the assertion is for another audience",
            ));
        }
        Ok(AssertedUser {
            name_id: child(subject, ASSERTION_NAMESPACE, saml::NAME_ID).map(|name_id| {
                let attribute = |name| name_id.attribute(None, name).map(str::to_owned);
                AssertedName {
                    format: attribute(saml::FORMAT),
                    name_qualifier: attribute(saml::NAME_QUALIFIER),
                    sp_name_qualifier: attribute(saml::SP_NAME_QUALIFIER),
                    value: name_id.text().trim().to_owned(),
                }
            }),
            session_index: child(assertion, ASSERTION_NAMESPACE, saml::AUTHN_STATEMENT)
                .and_then(|statement| statement.attribute(None, saml::SESSION_INDEX))
                .map(str::to_owned),
            attributes: children(assertion, ASSERTION_NAMESPACE, saml::ATTRIBUTE_STATEMENT)
                .flat_map(|statement| children(statement, ASSERTION_NAMESPACE, saml::ATTRIBUTE))
                .filter_map(|attribute| {
                    Some(AssertedAttribute {
                        name: attribute.attribute(None, saml::NAME)?.to_owned(),
                        friendly_name: attribute
                            .attribute(None, saml::FRIENDLY_NAME)
                            .map(str::to_owned),
                        values: children(attribute, ASSERTION_NAMESPACE, saml::ATTRIBUTE_VALUE)
                            .map(Element::text)
                            .collect(),
                    })
                })
                .collect(),
        })
    }

    /// Whether the subject confirmation `data` is for the recipient and names the request, and
    /// has not expired. Without the request's id, an assertion taken from one login would sign
    /// in another, even when only the assertion is signed.
    fn confirms(&self, data: &Element) -> SamlResult<bool> {
        let expired = match data.attribute(None, saml::NOT_ON_OR_AFTER) {
            Some(expiry) => instant(expiry)?.saturating_add(self.clock_skew) <= self.now,
            None => true,
        };
        Ok(
            data.attribute(None, saml::RECIPIENT) == Some(self.recipient)
                && data.attribute(None, saml::IN_RESPONSE_TO) == Some(self.in_response_to)
                && !expired,
        )
    }

    /// Whether the times of `conditions` hold now, within the clock skew.
    fn in_time(&self, conditions: &Element) -> SamlResult<()> {
        let early = conditions
            .attribute(None, saml::NOT_BEFORE)
            .map(instant)
            .transpose()?
            .is_some_and(|start| self.now.saturating_add(self.clock_skew) < start);
        let late = conditions
            .attribute(None, saml::NOT_ON_OR_AFTER)
            .map(instant)
            .transpose()?
            .is_some_and(|end| end.saturating_add(self.clock_skew) <= self.now);
        if early || late {
            Err(SamlError::malformed("the assertion is not valid now"))
        } else {
            Ok(())
        }
    }
}

fn signed(element: &Element) -> bool {
    children(element, DSIG_NAMESPACE, dsig::SIGNATURE)
        .next()
        .is_some()
}
