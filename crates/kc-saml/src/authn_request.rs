use chrono::DateTime;
use kc_crypto::VerificationKey;
use kc_crypto::x509::Certificate;
use kc_model::{
    AcrValue, AuthnContextComparison, IdpInitiatedSso, NameIdFormat, NameIdPolicy, RequestSigning,
    RequestedAuthnContext, ResponseBinding, SamlAuthnRequest, SamlBinding, SamlSettings, Timestamp,
};
use kc_xmlsec::Element;
use url::Url;

use crate::binding::{MessageKind, Received};
use crate::element::{child, flag};
use crate::error::{SamlError, SamlResult};
use crate::vocabulary::{
    ASSERTION_NAMESPACE, PROTOCOL_NAMESPACE, VERSION, comparison, saml, samlp,
};

/// An authentication request as its provider sent it (SAML Core 3.4.1), not yet validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthnRequest {
    pub id: String,
    pub issued_at: Timestamp,
    /// The provider's entity ID, the client ID of its client.
    pub issuer: String,
    pub destination: Option<String>,
    pub consumer: Option<Url>,
    pub protocol_binding: Option<SamlBinding>,
    /// The `NameIDPolicy` format as sent.
    pub name_id_format: Option<String>,
    pub force_authn: bool,
    pub is_passive: bool,
    /// The value of the `Subject`'s `NameID`.
    pub subject: Option<String>,
    pub requested_context: Option<RequestedAuthnContext>,
}

impl AuthnRequest {
    /// The authentication request `received` carries, read without checking its signature.
    /// Refused as `Malformed` for other messages, SAML versions other than 2.0, and requests
    /// without an `ID`, an `IssueInstant`, an `Issuer`, or with invalid values; as `Unsupported`
    /// for a `ProtocolBinding` other than HTTP-POST or HTTP-Redirect, and a
    /// `RequestedAuthnContext` without class references.
    pub fn read(received: &Received) -> SamlResult<Self> {
        let request = received.document().root();
        if received.kind() != MessageKind::Request
            || !request
                .name()
                .is(Some(PROTOCOL_NAMESPACE), samlp::AUTHN_REQUEST)
        {
            return Err(SamlError::malformed("not an authentication request"));
        }
        if request.attribute(None, samlp::VERSION) != Some(VERSION) {
            return Err(SamlError::malformed("only SAML 2.0 requests are taken"));
        }
        let required = |name: &str| {
            request
                .attribute(None, name)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| SamlError::malformed(format!("the request has no {name}")))
        };
        let issued_at = DateTime::parse_from_rfc3339(required(samlp::ISSUE_INSTANT)?)
            .map_err(|err| SamlError::malformed(format!("IssueInstant: {err}")))?
            .to_utc();
        Ok(Self {
            id: required(samlp::ID)?.to_owned(),
            issued_at,
            issuer: child(request, ASSERTION_NAMESPACE, saml::ISSUER)
                .map(|issuer| issuer.text().trim().to_owned())
                .filter(|issuer| !issuer.is_empty())
                .ok_or_else(|| SamlError::malformed("the request has no Issuer"))?,
            destination: request
                .attribute(None, samlp::DESTINATION)
                .map(str::to_owned),
            consumer: request
                .attribute(None, samlp::ASSERTION_CONSUMER_SERVICE_URL)
                .map(|url| {
                    Url::parse(url).map_err(|err| {
                        SamlError::malformed(format!("AssertionConsumerServiceURL: {err}"))
                    })
                })
                .transpose()?,
            protocol_binding: request
                .attribute(None, samlp::PROTOCOL_BINDING)
                .map(|uri| {
                    SamlBinding::parse(uri).ok_or_else(|| {
                        SamlError::unsupported(format!("responses over the binding {uri}"))
                    })
                })
                .transpose()?,
            name_id_format: child(request, PROTOCOL_NAMESPACE, samlp::NAME_ID_POLICY)
                .and_then(|policy| policy.attribute(None, samlp::FORMAT))
                .map(str::to_owned),
            force_authn: flag(request, samlp::FORCE_AUTHN),
            is_passive: flag(request, samlp::IS_PASSIVE),
            subject: child(request, ASSERTION_NAMESPACE, saml::SUBJECT)
                .and_then(|subject| child(subject, ASSERTION_NAMESPACE, saml::NAME_ID))
                .map(|name_id| name_id.text().trim().to_owned())
                .filter(|name_id| !name_id.is_empty()),
            requested_context: child(request, PROTOCOL_NAMESPACE, samlp::REQUESTED_AUTHN_CONTEXT)
                .map(requested_context)
                .transpose()?,
        })
    }

    /// The request of the provider `settings` describe, received at the realm's SAML
    /// `endpoint`:
    ///
    /// - its signature verifies with one of the provider's certificates when signed requests
    ///   are required (refused as `Signature`); otherwise it is not checked;
    /// - its `Destination` is `endpoint`, and a signed request has one;
    /// - the response goes to the assertion consumer it names, which must be the provider's,
    ///   or else to the provider's of the response binding, then to any of the provider's;
    /// - the response binding is HTTP-POST when the provider wants it, else the one it asks
    ///   for, the one of the consumer it names, or HTTP-POST;
    /// - the name ID format is the provider's forced one, else the one it asks for, its
    ///   default when it asks for none or for the unspecified one; refused as `Unsupported`
    ///   for a format the realm does not support.
    pub fn validate(
        self,
        received: &Received,
        settings: &SamlSettings,
        endpoint: &str,
    ) -> SamlResult<SamlAuthnRequest> {
        signature(received, &settings.requests)?;
        match (self.destination.as_deref(), received.is_signed()) {
            (Some(destination), _) if destination != endpoint => Err(SamlError::malformed(
                "the request is for another destination",
            )),
            (None, true) => Err(SamlError::malformed(
                "a signed request names its destination",
            )),
            _ => Ok(()),
        }?;
        let binding = match settings.binding {
            ResponseBinding::Post => SamlBinding::HttpPost,
            ResponseBinding::Requested => self
                .protocol_binding
                .or_else(|| {
                    self.consumer.as_ref().and_then(|consumer| {
                        SamlBinding::ALL.into_iter().find(|binding| {
                            settings.assertion_consumers.of(*binding) == Some(consumer)
                        })
                    })
                })
                .unwrap_or(SamlBinding::HttpPost),
        };
        let consumer = match self.consumer {
            Some(consumer) => SamlBinding::ALL
                .into_iter()
                .any(|binding| settings.assertion_consumers.of(binding) == Some(&consumer))
                .then_some(consumer)
                .ok_or_else(|| {
                    SamlError::malformed("the assertion consumer is not one of the provider's")
                })?,
            None => settings
                .assertion_consumers
                .of(binding)
                .or_else(|| {
                    SamlBinding::ALL
                        .into_iter()
                        .find_map(|binding| settings.assertion_consumers.of(binding))
                })
                .cloned()
                .ok_or_else(|| SamlError::malformed("the provider has no assertion consumer"))?,
        };
        Ok(SamlAuthnRequest {
            id: Some(self.id),
            consumer,
            binding,
            relay_state: received.relay_state().map(str::to_owned),
            name_id: name_id(self.name_id_format.as_deref(), settings.name_id)?,
            force_authn: self.force_authn,
            is_passive: self.is_passive,
            login_hint: self.subject,
            requested_context: self.requested_context,
        })
    }
}

/// The request of a login the provider did not ask for (IdP-initiated SSO), when it takes such
/// logins: the response goes to its HTTP-POST consumer by that binding, else to its
/// HTTP-Redirect one, with `relay_state`, else the provider's own, and names the user in its
/// default or forced format.
pub fn unsolicited(
    settings: &SamlSettings,
    relay_state: Option<String>,
) -> Option<SamlAuthnRequest> {
    let IdpInitiatedSso::Enabled {
        relay_state: own, ..
    } = &settings.idp_initiated
    else {
        return None;
    };
    let (binding, consumer) = SamlBinding::ALL.into_iter().find_map(|binding| {
        settings
            .assertion_consumers
            .of(binding)
            .map(|url| (binding, url))
    })?;
    Some(SamlAuthnRequest {
        id: None,
        consumer: consumer.clone(),
        binding,
        relay_state: relay_state.or_else(|| own.clone()),
        name_id: match settings.name_id {
            NameIdPolicy::Requested { default } => default,
            NameIdPolicy::Forced { format } => format,
        },
        force_authn: false,
        is_passive: false,
        login_hint: None,
        requested_context: None,
    })
}

fn signature(received: &Received, requests: &RequestSigning) -> SamlResult<()> {
    match requests {
        RequestSigning::Optional => Ok(()),
        RequestSigning::Required { certificates } => {
            let trusted: Vec<Certificate> = certificates
                .iter()
                .filter_map(|certificate| Certificate::from_base64(certificate.as_str()).ok())
                .collect();
            let keys: Vec<&dyn VerificationKey> = trusted
                .iter()
                .map(|certificate| certificate as &dyn VerificationKey)
                .collect();
            received.verified(&keys).map(drop)
        }
    }
}

fn name_id(requested: Option<&str>, policy: NameIdPolicy) -> SamlResult<NameIdFormat> {
    match (policy, requested.map(NameIdFormat::parse)) {
        (NameIdPolicy::Requested { default }, None | Some(Some(NameIdFormat::Unspecified))) => {
            Ok(default)
        }
        (NameIdPolicy::Forced { format }, _)
        | (NameIdPolicy::Requested { .. }, Some(Some(format))) => Ok(format),
        (NameIdPolicy::Requested { .. }, Some(None)) => Err(SamlError::unsupported(format!(
            "the name ID format {}",
            requested.unwrap_or_default()
        ))),
    }
}

fn requested_context(element: &Element) -> SamlResult<RequestedAuthnContext> {
    let comparison = match element.attribute(None, samlp::COMPARISON) {
        None | Some(comparison::EXACT) => Ok(AuthnContextComparison::Exact),
        Some(comparison::MINIMUM) => Ok(AuthnContextComparison::Minimum),
        Some(comparison::MAXIMUM) => Ok(AuthnContextComparison::Maximum),
        Some(comparison::BETTER) => Ok(AuthnContextComparison::Better),
        Some(other) => Err(SamlError::malformed(format!("the comparison {other}"))),
    }?;
    let class_refs = element
        .child_elements()
        .filter(|child| {
            child
                .name()
                .is(Some(ASSERTION_NAMESPACE), saml::AUTHN_CONTEXT_CLASS_REF)
        })
        .map(|class_ref| {
            AcrValue::parse(class_ref.text().trim())
                .map_err(|err| SamlError::malformed(err.to_string()))
        })
        .collect::<SamlResult<Vec<_>>>()?;
    if class_refs.is_empty() {
        Err(SamlError::unsupported(
            "authentication contexts other than class references",
        ))
    } else {
        Ok(RequestedAuthnContext {
            comparison,
            class_refs,
        })
    }
}
