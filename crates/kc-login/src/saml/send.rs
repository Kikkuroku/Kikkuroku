use kc_authn::Message;
use kc_crypto::SigningKey;
use kc_model::{NameIdFormat, Realm, SamlAuthnRequest, SamlBinding, SamlSettings};
use kc_oidc::Issuer;
use kc_oidc::logout::LoggedOut;
use kc_saml::vocabulary::note;
use kc_saml::{
    AssertedName, Assertion, LogoutNotice, NameId, Outgoing, Protection, Response, Status,
};
use url::Url;

use crate::error::{LoginError, LoginResult};
use crate::service::{Browser, Outcome};

use super::answer::{answered, message_id};

/// The logout requests the browser takes to the SAML providers of `logged_out` over
/// HTTP-Redirect, signed by the realm's key of each provider's algorithm: those with such a
/// logout endpoint and the name they know the user by noted.
pub fn logout_urls(issuer: &Issuer<'_>, realm: &Realm, logged_out: &LoggedOut) -> Vec<Url> {
    logged_out
        .saml
        .iter()
        .filter_map(|participant| {
            let settings = participant.client.saml()?;
            let destination = settings.logout.redirect.as_ref()?;
            let name_id = NameId {
                format: participant
                    .notes
                    .get(note::NAME_ID_FORMAT)
                    .and_then(|format| NameIdFormat::parse(format))?,
                value: participant.notes.get(note::NAME_ID)?.clone(),
            };
            let algorithm = settings
                .signature_algorithm
                .unwrap_or(realm.tokens.signature_algorithm);
            let key = issuer.keys.signer(algorithm.into())?;
            let id = message_id().ok()?;
            let notice = LogoutNotice {
                id: &id,
                issuer: issuer.url,
                destination,
                issued_at: issuer.now,
                name_id: &AssertedName::from(&name_id),
                session_index: Some(&participant.session.to_string()),
            };
            match notice.send(Some(key), SamlBinding::HttpRedirect, None) {
                Ok(Outgoing::Redirect { location }) => Some(location),
                Ok(Outgoing::Post { .. }) => None,
                Err(err) => {
                    tracing::warn!(error = %err, "SAML logout request not built");
                    None
                }
            }
        })
        .collect()
}

/// The response to `request` with `status` and `assertion`, signed by the realm's key of the
/// provider's algorithm.
pub(super) fn send(
    browser: Browser<'_>,
    settings: &SamlSettings,
    request: &SamlAuthnRequest,
    status: &Status,
    assertion: Option<&Assertion<'_>>,
) -> LoginResult<Outcome> {
    let key = signer(browser, settings)?;
    let id = message_id()?;
    let response = Response {
        id: &id,
        issuer: browser.issuer.url,
        destination: &request.consumer,
        in_response_to: request.id.as_deref(),
        issued_at: browser.issuer.now,
        status,
    };
    let protection = Protection {
        signed: settings.signed,
        key,
        encryption: &settings.encryption,
    };
    Ok(
        match response.send(
            assertion,
            &protection,
            request.binding,
            request.relay_state.as_deref(),
        ) {
            Ok(outgoing) => Outcome::Respond(answered(outgoing)),
            Err(err) => {
                tracing::error!(error = %err, "SAML response not built");
                Outcome::Error(Message::InvalidRequest)
            }
        },
    )
}

/// The realm's key of the provider's signature algorithm, else of the realm's.
pub(super) fn signer<'a>(
    browser: Browser<'a>,
    settings: &SamlSettings,
) -> LoginResult<&'a SigningKey> {
    let algorithm = settings
        .signature_algorithm
        .unwrap_or(browser.realm.tokens.signature_algorithm);
    browser
        .issuer
        .keys
        .signer(algorithm.into())
        .ok_or_else(|| LoginError::internal("no realm key signs SAML messages"))
}
