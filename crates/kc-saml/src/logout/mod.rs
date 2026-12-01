mod notice;

use chrono::TimeDelta;
use kc_model::{RequestSigning, SaturatingTime, Timestamp};

use crate::binding::Received;
use crate::element::{child, children};
use crate::error::{SamlError, SamlResult};
use crate::request::{header, instant, trusted};
use crate::vocabulary::{
    ASSERTION_NAMESPACE, LOGOUT_REQUEST_MAX_AGE_SECS, PROTOCOL_NAMESPACE, saml, samlp,
};

pub use notice::LogoutNotice;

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

    /// Until when the request, issued recently as seen at `now` by clocks at most `clock_skew`
    /// apart, is taken: [`LOGOUT_REQUEST_MAX_AGE_SECS`] after its `IssueInstant`, or its
    /// expiry when that is earlier. Refused as `Malformed` when it was issued longer ago or
    /// further ahead than the skew.
    pub fn usable_until(&self, now: Timestamp, clock_skew: TimeDelta) -> SamlResult<Timestamp> {
        let recent_until = self
            .issued_at
            .saturating_add(TimeDelta::seconds(LOGOUT_REQUEST_MAX_AGE_SECS))
            .saturating_add(clock_skew);
        if self.issued_at.saturating_sub(clock_skew) > now || recent_until < now {
            return Err(SamlError::malformed(
                "the logout request was not issued recently",
            ));
        }
        Ok(self
            .not_on_or_after
            .map_or(recent_until, |expiry| expiry.min(recent_until)))
    }
}
