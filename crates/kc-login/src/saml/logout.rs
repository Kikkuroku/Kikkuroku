use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{Client, ClientIdentifier, RequestSigning, SamlBinding, UserSessionId};
use kc_oidc::authorize::AuthorizationResponse;
use kc_saml::vocabulary::note;
use kc_saml::{LogoutRequest, Received, Response, Status};

use crate::error::LoginResult;
use crate::identity::sso_session;
use crate::service::Browser;

use super::answer::{answered, message_id};
use super::send::signer;

/// The logout request `received` carries for the realm's SAML `endpoint`, validated against
/// the settings of its enabled provider, with the provider's client; none when it is refused.
pub(crate) async fn logout_request(
    browser: Browser<'_>,
    received: &Received,
    endpoint: &str,
) -> LoginResult<Option<(Client, LogoutRequest)>> {
    let request = match LogoutRequest::read(received) {
        Ok(request) => request,
        Err(err) => {
            tracing::debug!(error = %err, "SAML logout request refused");
            return Ok(None);
        }
    };
    let Some(client) = provider_client(browser, &request.issuer).await? else {
        return Ok(None);
    };
    let Some(settings) = client.saml() else {
        return Ok(None);
    };
    match request.validate(received, &settings.requests, endpoint, browser.issuer.now) {
        Ok(request) => Ok(Some((client, request))),
        Err(err) => {
            tracing::debug!(error = %err, "SAML logout request refused");
            Ok(None)
        }
    }
}

/// The enabled client of the provider with the entity ID `issuer`.
pub(crate) async fn provider_client(
    browser: Browser<'_>,
    issuer: &str,
) -> LoginResult<Option<Client>> {
    let client = match ClientIdentifier::parse(issuer) {
        Ok(issuer) => {
            browser
                .tx
                .clients()
                .get_by_client_id(browser.realm.context(), &issuer)
                .await?
        }
        Err(_) => None,
    };
    Ok(client.filter(|client| client.enabled))
}

/// The sessions `request` of `client` ends: those its session indexes name when the client
/// signs its requests, else the browser's single sign-on session; of them, those the provider
/// has a part in under the name the request gives. An unsigned request could come from anyone
/// who learnt a session's index (every client sees it as `sid`), so it reaches the browser's
/// own session only.
pub(crate) async fn logout_sessions(
    browser: Browser<'_>,
    client: &Client,
    request: &LogoutRequest,
) -> LoginResult<Vec<UserSessionId>> {
    let signed = client
        .saml()
        .is_some_and(|settings| matches!(settings.requests, RequestSigning::Required { .. }));
    let named: Vec<UserSessionId> = request
        .session_indexes
        .iter()
        .filter(|_| signed)
        .filter_map(|index| index.parse().ok())
        .collect();
    let candidates = if named.is_empty() {
        sso_session(
            browser.tx,
            browser.realm,
            browser.issuer.now,
            browser.identity,
        )
        .await?
        .map(|(session, _)| session.id)
        .into_iter()
        .collect()
    } else {
        named
    };
    let realm = browser.realm.context();
    let parts = stream::iter(candidates)
        .then(|session| async move {
            browser
                .tx
                .client_sessions()
                .get(realm, session, client.id, browser.issuer.now)
                .await
        })
        .try_collect::<Vec<_>>()
        .await?;
    Ok(parts
        .into_iter()
        .flatten()
        .filter(|part| part.notes.get(note::NAME_ID) == Some(&request.name_id))
        .map(|part| part.user_session_id)
        .collect())
}

/// The provider's signed answer to `request`: a `LogoutResponse` at its logout endpoint of
/// `binding`, else at its other one, with `relay_state`; none without a logout endpoint.
pub(crate) fn logout_response(
    browser: Browser<'_>,
    client: &Client,
    request: &LogoutRequest,
    binding: SamlBinding,
    relay_state: Option<&str>,
) -> LoginResult<Option<AuthorizationResponse>> {
    let Some(settings) = client.saml() else {
        return Ok(None);
    };
    let Some((binding, destination)) = [binding]
        .into_iter()
        .chain(SamlBinding::ALL)
        .find_map(|binding| settings.logout.of(binding).map(|url| (binding, url)))
    else {
        return Ok(None);
    };
    let id = message_id()?;
    let response = Response {
        id: &id,
        issuer: browser.issuer.url,
        destination,
        in_response_to: Some(&request.id),
        issued_at: browser.issuer.now,
        status: &Status::Success,
    };
    match response.send_logout(Some(signer(browser, settings)?), binding, relay_state) {
        Ok(outgoing) => Ok(Some(answered(outgoing))),
        Err(err) => {
            tracing::error!(error = %err, "SAML logout response not built");
            Ok(None)
        }
    }
}
