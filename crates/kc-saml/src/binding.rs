use std::borrow::Cow;

use kc_crypto::{VerificationKey, from_base64};
use kc_model::SamlBinding;
use kc_xmlsec::vocabulary::{DSIG_NAMESPACE, dsig};
use kc_xmlsec::{Document, Element, Limits, SignatureMethod, parse, verify_enveloped};
use miniz_oxide::inflate::decompress_to_vec_with_limit;
use percent_encoding::percent_decode_str;

use crate::error::{SamlError, SamlResult};
use crate::vocabulary::{PROTOCOL_NAMESPACE, parameter, query, samlp};

/// What a binding carries, named by the parameter carrying it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageKind {
    /// `SAMLRequest`: authentication and logout requests.
    Request,
    /// `SAMLResponse`: the answers to requests.
    Response,
}

impl MessageKind {
    pub const ALL: [Self; 2] = [Self::Request, Self::Response];

    pub const fn parameter(self) -> &'static str {
        match self {
            Self::Request => parameter::SAML_REQUEST,
            Self::Response => parameter::SAML_RESPONSE,
        }
    }
}

/// The protocol messages the realm takes, by their document element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SamlMessage {
    AuthnRequest,
    /// A response to an authentication request.
    Response,
    LogoutRequest,
    LogoutResponse,
}

/// A SAML message received over a binding, its signature not yet checked.
#[derive(Debug, Clone)]
pub struct Received {
    kind: MessageKind,
    document: Document,
    relay_state: Option<String>,
    carried: Carried,
}

#[derive(Debug, Clone)]
enum Carried {
    /// In the query string, signed there when signed at all.
    Redirect { signature: Option<QuerySignature> },
    /// In a form, signed within the message when signed at all.
    Post,
}

/// The signature of an HTTP-Redirect query (SAML Bindings 3.4.4.1).
#[derive(Debug, Clone)]
struct QuerySignature {
    method: SignatureMethod,
    /// The message, relay state and algorithm parameters as sent, in that order.
    signed: String,
    value: Vec<u8>,
}

impl Received {
    /// A message of the HTTP-Redirect binding (SAML Bindings 3.4.4) from the raw query string
    /// of the request: the DEFLATE-compressed, base64-encoded message, inflated to at most
    /// `limits.max_bytes` and parsed within `limits`, its relay state, and the signature of the
    /// query when `SigAlg` and `Signature` are given. Refused as `Malformed` without exactly one
    /// message parameter, with a repeated parameter, with one of `SigAlg` and `Signature`
    /// alone, or for a message that does not decode or parse; as `Unsupported` for a signature
    /// algorithm other than a [`SignatureMethod`].
    pub fn from_redirect(raw_query: &str, limits: &Limits) -> SamlResult<Self> {
        let pairs: Vec<(&str, &str)> = raw_query
            .split(query::PAIRS)
            .filter(|pair| !pair.is_empty())
            .map(|pair| pair.split_once(query::NAME_VALUE).unwrap_or((pair, "")))
            .collect();
        let (kind, message) = message(&pairs)?;
        let relay_state = single(&pairs, parameter::RELAY_STATE)?;
        let signature = match (
            single(&pairs, parameter::SIG_ALG)?,
            single(&pairs, parameter::SIGNATURE)?,
        ) {
            (None, None) => None,
            (Some(algorithm), Some(value)) => Some(QuerySignature {
                method: SignatureMethod::parse(&decoded(algorithm)?).ok_or_else(|| {
                    SamlError::unsupported("the query is signed with an unsupported algorithm")
                })?,
                signed: [
                    Some((kind.parameter(), message)),
                    relay_state.map(|relay_state| (parameter::RELAY_STATE, relay_state)),
                    Some((parameter::SIG_ALG, algorithm)),
                ]
                .into_iter()
                .flatten()
                .map(|(name, value)| [name, query::NAME_VALUE, value].concat())
                .collect::<Vec<_>>()
                .join(query::PAIRS),
                value: base64_decoded(&decoded(value)?)?,
            }),
            _ => {
                return Err(SamlError::malformed(
                    "SigAlg and Signature are given together or not at all",
                ));
            }
        };
        let inflated =
            decompress_to_vec_with_limit(&base64_decoded(&decoded(message)?)?, limits.max_bytes)
                .map_err(|_| SamlError::malformed("the message does not inflate within limits"))?;
        Ok(Self {
            kind,
            document: parsed(&inflated, limits)?,
            relay_state: relay_state.map(decoded).transpose()?,
            carried: Carried::Redirect { signature },
        })
    }

    /// A message of the HTTP-POST binding (SAML Bindings 3.5.4) from the decoded fields of the
    /// form: the base64-encoded message, line breaks allowed, parsed within `limits`, and its
    /// relay state. Refused as `Malformed` without exactly one message field, with a repeated
    /// field, or for a message that does not decode or parse.
    pub fn from_post<'a>(
        fields: impl IntoIterator<Item = (&'a str, &'a str)>,
        limits: &Limits,
    ) -> SamlResult<Self> {
        let fields: Vec<(&str, &str)> = fields.into_iter().collect();
        let (kind, message) = message(&fields)?;
        Ok(Self {
            kind,
            document: parsed(&base64_decoded(message)?, limits)?,
            relay_state: single(&fields, parameter::RELAY_STATE)?.map(str::to_owned),
            carried: Carried::Post,
        })
    }

    pub fn kind(&self) -> MessageKind {
        self.kind
    }

    /// Which message this is, when it is one the realm takes.
    pub fn message(&self) -> Option<SamlMessage> {
        let root = self.document.root().name();
        [
            (
                MessageKind::Request,
                samlp::AUTHN_REQUEST,
                SamlMessage::AuthnRequest,
            ),
            (
                MessageKind::Response,
                samlp::RESPONSE,
                SamlMessage::Response,
            ),
            (
                MessageKind::Request,
                samlp::LOGOUT_REQUEST,
                SamlMessage::LogoutRequest,
            ),
            (
                MessageKind::Response,
                samlp::LOGOUT_RESPONSE,
                SamlMessage::LogoutResponse,
            ),
        ]
        .into_iter()
        .find(|(kind, local, _)| *kind == self.kind && root.is(Some(PROTOCOL_NAMESPACE), local))
        .map(|(_, _, message)| message)
    }

    pub fn binding(&self) -> SamlBinding {
        match self.carried {
            Carried::Redirect { .. } => SamlBinding::HttpRedirect,
            Carried::Post => SamlBinding::HttpPost,
        }
    }

    pub fn relay_state(&self) -> Option<&str> {
        self.relay_state.as_deref()
    }

    /// The message, whose signature is not checked.
    pub fn document(&self) -> &Document {
        &self.document
    }

    /// Whether the message comes signed: its query for HTTP-Redirect, its document element
    /// for HTTP-POST.
    pub fn is_signed(&self) -> bool {
        match &self.carried {
            Carried::Redirect { signature } => signature.is_some(),
            Carried::Post => self
                .document
                .root()
                .child_elements()
                .any(|child| child.name().is(Some(DSIG_NAMESPACE), dsig::SIGNATURE)),
        }
    }

    /// The message's document element once its signature verifies with one of `keys`: the
    /// signature of the query for HTTP-Redirect, the enveloped signature of the document
    /// element for HTTP-POST. Refused as `Signature` when unsigned or when no key verifies it.
    pub fn verified(&self, keys: &[&dyn VerificationKey]) -> SamlResult<&Element> {
        match &self.carried {
            Carried::Redirect { signature: None } => {
                Err(SamlError::signature("the query is not signed"))
            }
            Carried::Redirect {
                signature: Some(signature),
            } => keys
                .iter()
                .any(|key| {
                    key.verify_signature(
                        signature.method.key_algorithm(),
                        signature.signed.as_bytes(),
                        &signature.value,
                    )
                    .is_ok()
                })
                .then(|| self.document.root())
                .ok_or_else(|| SamlError::signature("no trusted key verifies the query")),
            Carried::Post => verify_enveloped(&self.document, self.document.root(), keys)
                .map(|verified| verified.element())
                .map_err(|err| SamlError::signature(err.to_string())),
        }
    }
}

/// The one message parameter among `pairs`, and what it carries.
fn message<'a>(pairs: &[(&'a str, &'a str)]) -> SamlResult<(MessageKind, &'a str)> {
    let found: Vec<(MessageKind, &str)> = MessageKind::ALL
        .into_iter()
        .map(|kind| single(pairs, kind.parameter()).map(|value| value.map(|value| (kind, value))))
        .collect::<SamlResult<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect();
    match found[..] {
        [message] => Ok(message),
        _ => Err(SamlError::malformed(
            "exactly one of SAMLRequest and SAMLResponse is expected",
        )),
    }
}

/// The value of `name` among `pairs`, if it is there once.
fn single<'a>(pairs: &[(&'a str, &'a str)], name: &str) -> SamlResult<Option<&'a str>> {
    match pairs
        .iter()
        .filter(|(given, _)| *given == name)
        .map(|(_, value)| *value)
        .collect::<Vec<_>>()[..]
    {
        [] => Ok(None),
        [value] => Ok(Some(value)),
        _ => Err(SamlError::malformed(format!(
            "{name} is given more than once"
        ))),
    }
}

/// A form-encoded query value decoded.
fn decoded(raw: &str) -> SamlResult<String> {
    percent_decode_str(&raw.replace(query::SPACE, " "))
        .decode_utf8()
        .map(Cow::into_owned)
        .map_err(|_| SamlError::malformed("a query value is not UTF-8"))
}

/// Standard base64, whitespace ignored.
fn base64_decoded(text: &str) -> SamlResult<Vec<u8>> {
    let compact: String = text
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect();
    from_base64(&compact).map_err(|err| SamlError::malformed(err.to_string()))
}

fn parsed(bytes: &[u8], limits: &Limits) -> SamlResult<Document> {
    parse(bytes, limits).map_err(|err| SamlError::malformed(err.to_string()))
}
