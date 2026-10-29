use kc_crypto::SigningKey;
use kc_model::{RequestSigning, SamlBinding, Timestamp};
use url::Url;

use crate::asserted::AssertedName;
use crate::binding::{MessageKind, Received};
use crate::element::{child, children};
use crate::error::{SamlError, SamlResult};
use crate::outgoing::{Outgoing, send};
use crate::request::{header, instant, trusted};
use crate::response::{assertion_element, instant as written, protocol};
use crate::vocabulary::{
    ASSERTION_NAMESPACE, PROTOCOL_NAMESPACE, USER_LOGOUT, VERSION, saml, samlp,
};

/// A logout request as a provider sent it (SAML Core 3.7.1), not yet validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutRequest {
    pub id: String,
    pub issued_at: Timestamp,
    /// The provider's entity ID, the client ID of its client.
    pub issuer: String,
    pub destination: Option<String>,
    /// When the request expires.
    pub not_on_or_after: Option<Timestamp>,
    /// The value of the subject's `NameID`.
    pub name_id: String,
    /// The sessions to end, by the `SessionIndex` of their assertions; none for all of the
    /// subject's sessions with the provider.
    pub session_indexes: Vec<String>,
}

impl LogoutRequest {
    /// The logout request `received` carries, read without checking its signature. Refused as
    /// `Malformed` for other messages, SAML versions other than 2.0, requests without an `ID`,
    /// an `IssueInstant`, an `Issuer` or a `NameID`, or with invalid times; as `Unsupported` for
    /// encrypted or other identifiers.
    pub fn read(received: &Received) -> SamlResult<Self> {
        let (request, header) = header(received, samlp::LOGOUT_REQUEST)?;
        let name_id = child(request, ASSERTION_NAMESPACE, saml::NAME_ID)
            .map(|name_id| name_id.text().trim().to_owned())
            .filter(|name_id| !name_id.is_empty())
            .ok_or_else(|| {
                SamlError::unsupported("logout requests are taken for a plain NameID only")
            })?;
        Ok(Self {
            id: header.id,
            issued_at: header.issued_at,
            issuer: header.issuer,
            destination: header.destination,
            not_on_or_after: request
                .attribute(None, samlp::NOT_ON_OR_AFTER)
                .map(instant)
                .transpose()?,
            name_id,
            session_indexes: children(request, PROTOCOL_NAMESPACE, samlp::SESSION_INDEX)
                .map(|index| index.text().trim().to_owned())
                .filter(|index| !index.is_empty())
                .collect(),
        })
    }

    /// The request of a provider signing as `requests` says, received at the realm's
    /// `endpoint` at `now`: its signature and destination as for authentication requests, and
    /// not expired (refused as `Malformed`).
    pub fn validate(
        self,
        received: &Received,
        requests: &RequestSigning,
        endpoint: &str,
        now: Timestamp,
    ) -> SamlResult<Self> {
        trusted(received, requests, self.destination.as_deref(), endpoint)?;
        if self.not_on_or_after.is_some_and(|expiry| now >= expiry) {
            Err(SamlError::malformed("the logout request expired"))
        } else {
            Ok(self)
        }
    }
}

/// A logout request the realm sends a provider, or an identity provider, for a session that
/// ended (SAML Core 3.7.1).
#[derive(Debug, Clone, Copy)]
pub struct LogoutNotice<'a> {
    /// A fresh `xs:ID`.
    pub id: &'a str,
    /// The realm's entity ID.
    pub issuer: &'a str,
    /// The provider's logout endpoint.
    pub destination: &'a Url,
    pub issued_at: Timestamp,
    /// The `NameID` of the user in the assertions of the session.
    pub name_id: &'a AssertedName,
    /// The ended session, as assertions name it; none for every session of the user.
    pub session_index: Option<&'a str>,
}

impl LogoutNotice<'_> {
    /// The request, for a user who logged out, by `binding` with `relay_state`, signed by
    /// `key` when given: enveloped over HTTP-POST, in the query over HTTP-Redirect.
    pub fn send(
        &self,
        key: Option<&SigningKey>,
        binding: SamlBinding,
        relay_state: Option<&str>,
    ) -> SamlResult<Outgoing> {
        let message = protocol(samlp::LOGOUT_REQUEST)
            .with_attribute(saml::ID, self.id)
            .with_attribute(saml::VERSION, VERSION)
            .with_attribute(saml::ISSUE_INSTANT, written(self.issued_at))
            .with_attribute(samlp::DESTINATION, self.destination.as_str())
            .with_attribute(samlp::REASON, USER_LOGOUT)
            .with_child(assertion_element(saml::ISSUER).with_text(self.issuer))
            .with_child(
                assertion_element(saml::NAME_ID)
                    .with_attribute_if(saml::FORMAT, self.name_id.format.as_deref())
                    .with_attribute_if(saml::NAME_QUALIFIER, self.name_id.name_qualifier.as_deref())
                    .with_attribute_if(
                        saml::SP_NAME_QUALIFIER,
                        self.name_id.sp_name_qualifier.as_deref(),
                    )
                    .with_text(self.name_id.value.clone()),
            )
            .with_children(
                self.session_index
                    .map(|index| protocol(samlp::SESSION_INDEX).with_text(index)),
            )
            .build();
        send(
            message,
            MessageKind::Request,
            self.destination,
            binding,
            relay_state,
            key,
        )
    }
}
