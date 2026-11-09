//! Logins of SAML authentication requests: the request a login answers, and the response.

use chrono::TimeDelta;
use futures::{StreamExt, TryStreamExt, stream};
use kc_authn::Message;
use kc_crypto::{SigningKey, random_token};
use kc_model::{
    Alias, AuthnContextComparison, AuthorizationRequest, Client, ClientIdentifier, Mapping,
    NameIdFormat, Prompt, ProtocolMapper, Realm, RequestSigning, RequestedAcr, SamlAuthnRequest,
    SamlBinding, SamlSettings, StringMap, TokenTarget, User, UserSessionId,
};
use kc_oidc::authorize::{AuthorizationResponse, SignedIn};
use kc_oidc::grant::{GrantContext, load_subject, mappers};
use kc_oidc::logout::LoggedOut;
use kc_oidc::organization::OrganizationSelection;
use kc_oidc::{Issuer, MapperRegistry, Reason};
use kc_saml::vocabulary::{ID_PREFIX, UNSPECIFIED_CONTEXT, note};
use kc_saml::{
    AssertedName, Assertion, Authentication, AuthnRequest, LogoutNotice, LogoutRequest, NameId,
    Outgoing, Protection, Received, Response, SamlError, Status, StatusCode, StatusDetail, Subject,
    mapped_attributes, unsolicited,
};
use kc_storage::{ClientQuery, Page};
use url::Url;

use crate::error::{LoginError, LoginResult};
use crate::identity::sso_session;
use crate::service::{Browser, Outcome};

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

/// The user a login signed in, as the provider's assertion tells of them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SignedUser<'a> {
    pub(crate) signed: &'a SignedIn,
    pub(crate) user: &'a User,
    /// The `acr` the login reached.
    pub(crate) acr: &'a str,
    /// The notes of the provider's client session.
    pub(crate) notes: &'a StringMap,
    pub(crate) name_id: &'a NameId,
}

/// What the login answers `request` of `client` with once it signed `user` in: an assertion
/// about the user with the attributes of the SAML mappers that apply.
pub(crate) async fn answer(
    browser: Browser<'_>,
    client: &Client,
    request: &SamlAuthnRequest,
    user: SignedUser<'_>,
) -> LoginResult<Outcome> {
    let SignedUser {
        signed,
        user,
        acr,
        notes,
        name_id,
    } = user;
    let Some(settings) = client.saml() else {
        return Ok(Outcome::Error(Message::InvalidRequest));
    };
    let registry = MapperRegistry::default();
    let ctx = GrantContext {
        tx: browser.tx,
        realm: browser.realm,
        client,
        issuer: browser.issuer,
        registry: &registry,
        dpop: None,
        certificate: None,
    };
    let applying: Vec<&ProtocolMapper> = mappers(client, &signed.scopes)
        .into_iter()
        .filter(|mapper| mapper.applies_to(TokenTarget::SamlAssertion))
        .collect();
    let token_subject = load_subject(
        &ctx,
        user,
        Some(&signed.user_session),
        &signed.scopes,
        &applying,
        Some(acr),
        &OrganizationSelection::of(notes),
    )
    .await?;
    let attributes = mapped_attributes(
        applying.iter().filter_map(|mapper| match &mapper.mapping {
            Mapping::SamlAttribute(attribute) => Some(attribute),
            _ => None,
        }),
        &token_subject,
    );
    let session = &signed.user_session;
    let authentication = Authentication {
        at: session.authenticated_at,
        session_index: session.id.to_string(),
        session_expires_at: Some(session.expires_at),
        context: if acr.is_empty() {
            UNSPECIFIED_CONTEXT.to_owned()
        } else {
            acr.to_owned()
        },
    };
    let id = message_id()?;
    let assertion = Assertion {
        id: &id,
        audience: client.client_id.as_str(),
        subject: name_id,
        lifespan: TimeDelta::from_std(
            settings
                .assertion_lifespan
                .unwrap_or(browser.realm.tokens.access_token_lifespan),
        )
        .unwrap_or_default(),
        one_time_use: settings.one_time_use,
        authentication: settings.authn_statement.then_some(&authentication),
        attributes: &attributes,
    };
    send(
        browser,
        settings,
        request,
        &Status::Success,
        Some(&assertion),
    )
}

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
    let Some(client) = client.filter(|client| client.enabled) else {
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

/// The failure response refusing `request` of `client` for `reason`.
pub(crate) fn refusal(
    browser: Browser<'_>,
    client: &Client,
    request: &SamlAuthnRequest,
    reason: &Reason,
) -> Outcome {
    let Some(settings) = client.saml() else {
        return Outcome::Error(Message::InvalidRequest);
    };
    let detail = match reason {
        Reason::LoginRequired | Reason::InteractionRequired => StatusDetail::NoPassive,
        Reason::UnmetAuthenticationRequirements => StatusDetail::NoAuthnContext,
        _ => StatusDetail::RequestDenied,
    };
    send(
        browser,
        settings,
        request,
        &failure(StatusCode::Responder, detail),
        None,
    )
    .unwrap_or_else(|err| {
        tracing::error!(error = %err, "SAML failure response not built");
        Outcome::Error(Message::InvalidRequest)
    })
}

fn failure(code: StatusCode, detail: StatusDetail) -> Status {
    Status::Failure {
        code,
        detail: Some(detail),
        message: None,
    }
}

/// The response to `request` with `status` and `assertion`, signed by the realm's key of the
/// provider's algorithm.
fn send(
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
fn signer<'a>(browser: Browser<'a>, settings: &SamlSettings) -> LoginResult<&'a SigningKey> {
    let algorithm = settings
        .signature_algorithm
        .unwrap_or(browser.realm.tokens.signature_algorithm);
    browser
        .issuer
        .keys
        .signer(algorithm.into())
        .ok_or_else(|| LoginError::internal("no realm key signs SAML messages"))
}

/// How the browser takes `outgoing` to the provider.
fn answered(outgoing: Outgoing) -> AuthorizationResponse {
    match outgoing {
        Outgoing::Post { action, fields } => AuthorizationResponse::FormPost {
            action,
            fields: fields
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        },
        Outgoing::Redirect { location } => AuthorizationResponse::Redirect(location),
    }
}

/// A fresh `xs:ID`.
fn message_id() -> LoginResult<String> {
    Ok([ID_PREFIX, random_token(RANDOM_BYTES)?.expose()].concat())
}
