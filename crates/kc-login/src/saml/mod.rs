//! Logins of SAML authentication requests: the request a login answers, and the response.

mod answer;
mod logout;
mod send;

use kc_authn::Message;
use kc_crypto::random_token;
use kc_model::{
    Alias, AuthnContextComparison, AuthorizationRequest, Client, ClientIdentifier, Prompt,
    RequestedAcr, SamlAuthnRequest, User,
};
use kc_saml::vocabulary::note;
use kc_saml::{
    AuthnRequest, NameId, Received, SamlError, StatusCode, StatusDetail, Subject, unsolicited,
};
use kc_storage::{ClientQuery, Page};

use crate::error::LoginResult;
use crate::service::{Browser, Outcome};

use self::answer::failure;
pub(crate) use self::answer::{SignedUser, answer, refusal};
pub(crate) use self::logout::{logout_request, logout_response, logout_sessions, provider_client};
pub use self::send::logout_urls;
use self::send::send;

/// Random bytes of message IDs and transient name IDs.
pub(crate) const RANDOM_BYTES: usize = 16;

/// The authentication request `received` carries for the realm's SAML `endpoint`, validated
/// against its provider's settings, as the request a login answers, with the provider's
/// client; the message of the error page when it is refused.
pub(crate) async fn requested(
    browser: Browser<'_>,
    received: &Received,
    endpoint: &str,
) -> LoginResult<Result<(Client, AuthorizationRequest), Message>> {
    let refused = |err: &SamlError| {
        tracing::debug!(error = %err, "SAML authentication request refused");
        Message::InvalidRequest
    };
    let request = match AuthnRequest::read(received) {
        Ok(request) => request,
        Err(err) => return Ok(Err(refused(&err))),
    };
    let client = match ClientIdentifier::parse(&request.issuer) {
        Ok(issuer) => {
            browser
                .tx
                .clients()
                .get_by_client_id(browser.realm.context(), &issuer)
                .await?
        }
        Err(_) => None,
    };
    let Some((client, settings)) = client
        .filter(|client| client.enabled)
        .and_then(|client| client.saml().cloned().map(|settings| (client, settings)))
    else {
        return Ok(Err(Message::InvalidRequest));
    };
    Ok(match request.validate(received, &settings, endpoint) {
        Ok(saml) => Ok((client, login_request(saml))),
        Err(err) => Err(refused(&err)),
    })
}

/// The request of an IdP-initiated login of the enabled provider whose such logins go by
/// `name`, with `relay_state` for it, and the provider's client; none without such a provider.
pub(crate) async fn unsolicited_request(
    browser: Browser<'_>,
    name: &Alias,
    relay_state: Option<String>,
) -> LoginResult<Option<(Client, AuthorizationRequest)>> {
    let query = ClientQuery {
        idp_initiated: Some(name.clone()),
        ..ClientQuery::default()
    };
    let client = browser
        .tx
        .clients()
        .search(browser.realm.context(), &query, Page::first(1))
        .await?
        .into_iter()
        .find(|client| client.enabled);
    Ok(client.and_then(|client| {
        client
            .saml()
            .and_then(|settings| unsolicited(settings, relay_state))
            .map(|request| (client.clone(), AuthorizationRequest::from(request)))
    }))
}

/// What the login asks of the user for `saml`: `ForceAuthn` as `prompt=login`, `IsPassive` as
/// `prompt=none`, the subject as login hint, and the requested contexts as `acr` values, which
/// the login must reach for the exact and minimum comparisons and aims for otherwise.
fn login_request(saml: SamlAuthnRequest) -> AuthorizationRequest {
    let prompt = [
        (saml.force_authn, Prompt::Login),
        (saml.is_passive, Prompt::None),
    ]
    .into_iter()
    .filter_map(|(asked, prompt)| asked.then_some(prompt))
    .collect();
    let acr = saml
        .requested_context
        .as_ref()
        .map_or(RequestedAcr::Unspecified, |context| {
            match context.comparison {
                AuthnContextComparison::Exact | AuthnContextComparison::Minimum => {
                    RequestedAcr::essential(context.class_refs.clone())
                }
                AuthnContextComparison::Maximum | AuthnContextComparison::Better => {
                    RequestedAcr::voluntary(context.class_refs.clone())
                }
            }
        });
    AuthorizationRequest {
        prompt,
        login_hint: saml.login_hint.clone(),
        acr,
        ..AuthorizationRequest::from(saml)
    }
}

/// The name `client` knows `user` by in the format of `request`, or the `InvalidNameIDPolicy`
/// failure for a user without a name in that format.
pub(crate) fn named(
    browser: Browser<'_>,
    client: &Client,
    request: &SamlAuthnRequest,
    user: &User,
) -> LoginResult<Result<NameId, Outcome>> {
    let Some(settings) = client.saml() else {
        return Ok(Err(Outcome::Error(Message::InvalidRequest)));
    };
    let transient = random_token(RANDOM_BYTES)?;
    let subject = Subject {
        user,
        provider: &client.client_id,
        identifier_secret: browser.realm.identifier_secret.as_ref(),
        transient: transient.expose(),
    };
    match subject.name_id(request.name_id) {
        Ok(name_id) => Ok(Ok(name_id)),
        Err(err) => {
            tracing::debug!(error = %err, "the user has no name of the requested format");
            let status = failure(StatusCode::Responder, StatusDetail::InvalidNameIdPolicy);
            send(browser, settings, request, &status, None).map(Err)
        }
    }
}

/// The client session notes of `name_id`, which logout requests name the user by.
pub(crate) fn noted(name_id: &NameId) -> [(String, String); 2] {
    [
        (note::NAME_ID.to_owned(), name_id.value.clone()),
        (
            note::NAME_ID_FORMAT.to_owned(),
            name_id.format.uri().to_owned(),
        ),
    ]
}
