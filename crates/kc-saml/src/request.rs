use chrono::DateTime;
use kc_crypto::VerificationKey;
use kc_crypto::x509::Certificate;
use kc_model::{RequestSigning, SamlSettings, Timestamp};
use kc_xmlsec::Element;

use crate::binding::{MessageKind, Received};
use crate::element::child;
use crate::error::{SamlError, SamlResult};
use crate::vocabulary::{ASSERTION_NAMESPACE, PROTOCOL_NAMESPACE, VERSION, saml, samlp};

/// What every request carries (SAML Core 3.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) id: String,
    pub(crate) issued_at: Timestamp,
    /// The sender's entity ID.
    pub(crate) issuer: String,
    pub(crate) destination: Option<String>,
}

/// The request `local` that `received` carries, with its header; refused as `Malformed` for
/// other messages, SAML versions other than 2.0, and requests without an `ID`, an
/// `IssueInstant` or an `Issuer`.
pub(crate) fn header<'a>(received: &'a Received, local: &str) -> SamlResult<(&'a Element, Header)> {
    let request = received.document().root();
    if received.kind() != MessageKind::Request
        || !request.name().is(Some(PROTOCOL_NAMESPACE), local)
    {
        return Err(SamlError::malformed(format!("not a {local}")));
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
    let header = Header {
        id: required(samlp::ID)?.to_owned(),
        issued_at: instant(required(samlp::ISSUE_INSTANT)?)?,
        issuer: child(request, ASSERTION_NAMESPACE, saml::ISSUER)
            .map(|issuer| issuer.text().trim().to_owned())
            .filter(|issuer| !issuer.is_empty())
            .ok_or_else(|| SamlError::malformed("the request has no Issuer"))?,
        destination: request
            .attribute(None, samlp::DESTINATION)
            .map(str::to_owned),
    };
    Ok((request, header))
}

/// An `xs:dateTime` with its time zone.
pub(crate) fn instant(text: &str) -> SamlResult<Timestamp> {
    DateTime::parse_from_rfc3339(text)
        .map(|at| at.to_utc())
        .map_err(|err| SamlError::malformed(format!("a time: {err}")))
}

/// Whether the provider `settings` describe sent `received` to the realm's SAML `endpoint`:
/// its signature verifies with one of the provider's certificates when signed requests are
/// required (refused as `Signature`), else it is not checked; its `destination` is `endpoint`,
/// and a signed request has one (refused as `Malformed`).
pub(crate) fn trusted(
    received: &Received,
    settings: &SamlSettings,
    destination: Option<&str>,
    endpoint: &str,
) -> SamlResult<()> {
    signature(received, &settings.requests)?;
    match (destination, received.is_signed()) {
        (Some(destination), _) if destination != endpoint => Err(SamlError::malformed(
            "the request is for another destination",
        )),
        (None, true) => Err(SamlError::malformed(
            "a signed request names its destination",
        )),
        _ => Ok(()),
    }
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
