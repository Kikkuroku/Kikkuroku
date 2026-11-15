mod assertion;
mod checks;

use chrono::TimeDelta;
use kc_crypto::x509::Certificate;
use kc_crypto::{DecryptionKey, VerificationKey};
use kc_model::{ProviderSignatures, StringMap, Timestamp};
use kc_xmlsec::vocabulary::{DSIG_NAMESPACE, dsig};
use kc_xmlsec::{Document, Element, verify_enveloped};

use crate::element::children;
use crate::error::{SamlError, SamlResult};
use crate::response::NameId;
use crate::vocabulary::broker_note;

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

pub(super) fn signed(element: &Element) -> bool {
    children(element, DSIG_NAMESPACE, dsig::SIGNATURE)
        .next()
        .is_some()
}

impl ExpectedResponse<'_> {
    /// Whether `element` of `document` is signed; refused when its signature does not verify
    /// with one of the provider's keys.
    pub(super) fn verified(&self, document: &Document, element: &Element) -> SamlResult<bool> {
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
    pub(super) fn given(&self, response_signed: bool, assertion_signed: bool) -> SamlResult<()> {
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
}
