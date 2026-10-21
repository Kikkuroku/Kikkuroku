use serde::Deserialize;

use crate::webauthn::error::{WebAuthnError, WebAuthnErrorKind, WebAuthnResult};
use crate::webauthn::relying_party::{Challenge, RelyingParty};

/// The members of collected client data (WebAuthn section 5.8.1) a relying party checks;
/// others are ignored.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    #[serde(rename = "type")]
    ceremony: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: bool,
}

/// Checks `json` was collected for `ceremony` with `challenge` on one of the relying party's
/// origins, outside of cross-origin frames.
pub(crate) fn check(
    json: &[u8],
    ceremony: &str,
    challenge: &Challenge,
    relying_party: &RelyingParty,
) -> WebAuthnResult<()> {
    let data: ClientData = serde_json::from_slice(json).map_err(|_| WebAuthnError::malformed())?;
    if data.ceremony != ceremony {
        Err(WebAuthnErrorKind::WrongCeremony.into())
    } else if !challenge.matches(&data.challenge) {
        Err(WebAuthnErrorKind::ChallengeMismatch.into())
    } else if !relying_party.allows(&data.origin) {
        Err(WebAuthnErrorKind::OriginMismatch.into())
    } else if data.cross_origin {
        Err(WebAuthnErrorKind::CrossOrigin.into())
    } else {
        Ok(())
    }
}
