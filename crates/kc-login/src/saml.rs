//! Logins of SAML authentication requests: the request a login answers, and the response.

use chrono::TimeDelta;
use kc_authn::Message;
use kc_crypto::random_token;
use kc_model::{
    Alias, AuthnContextComparison, AuthorizationRequest, Client, ClientIdentifier, Mapping, Prompt,
    ProtocolMapper, RequestedAcr, SamlAuthnRequest, SamlSettings, StringMap, TokenTarget, User,
};
use kc_oidc::authorize::{AuthorizationResponse, SignedIn};
use kc_oidc::grant::{GrantContext, load_subject, mappers};
use kc_oidc::organization::OrganizationSelection;
use kc_oidc::{MapperRegistry, Reason};
use kc_saml::vocabulary::{ID_PREFIX, UNSPECIFIED_CONTEXT};
use kc_saml::{
    Assertion, Authentication, AuthnRequest, Outgoing, Protection, Received, Response, SamlError,
    Status, StatusCode, StatusDetail, Subject, mapped_attributes, unsolicited,
};
use kc_storage::{ClientQuery, Page};

use crate::error::{LoginError, LoginResult};
use crate::service::{Browser, Outcome};

/// Random bytes of message IDs and transient name IDs.
const RANDOM_BYTES: usize = 16;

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

/// What the login answers `request` of `client` with once it signed `user` in, having reached
/// `acr`: an assertion about the user with the attributes of the SAML mappers that apply.
/// A user the provider's name ID format cannot name gets an `InvalidNameIDPolicy` failure.
pub(crate) async fn answer(
    browser: Browser<'_>,
    client: &Client,
    request: &SamlAuthnRequest,
    signed: &SignedIn,
    user: &User,
    acr: &str,
    notes: &StringMap,
) -> LoginResult<Outcome> {
    let Some(settings) = client.saml() else {
        return Ok(Outcome::Error(Message::InvalidRequest));
    };
    let transient = random_token(RANDOM_BYTES)?;
    let subject = Subject {
        user,
        provider: &client.client_id,
        identifier_secret: browser.realm.identifier_secret.as_ref(),
        transient: transient.expose(),
    };
    let name_id = match subject.name_id(request.name_id) {
        Ok(name_id) => name_id,
        Err(err) => {
            tracing::debug!(error = %err, "the user has no name of the requested format");
            let status = failure(StatusCode::Responder, StatusDetail::InvalidNameIdPolicy);
            return send(browser, settings, request, &status, None);
        }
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
        subject: &name_id,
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
    let algorithm = settings
        .signature_algorithm
        .unwrap_or(browser.realm.tokens.signature_algorithm);
    let key = browser
        .issuer
        .keys
        .signer(algorithm.into())
        .ok_or_else(|| LoginError::internal("no realm key signs SAML responses"))?;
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
            Ok(Outgoing::Post { action, fields }) => {
                Outcome::Respond(AuthorizationResponse::FormPost {
                    action,
                    fields: fields
                        .into_iter()
                        .map(|(name, value)| (name.to_owned(), value))
                        .collect(),
                })
            }
            Ok(Outgoing::Redirect { location }) => {
                Outcome::Respond(AuthorizationResponse::Redirect(location))
            }
            Err(err) => {
                tracing::error!(error = %err, "SAML response not built");
                Outcome::Error(Message::InvalidRequest)
            }
        },
    )
}

/// A fresh `xs:ID`.
fn message_id() -> LoginResult<String> {
    Ok([ID_PREFIX, random_token(RANDOM_BYTES)?.expose()].concat())
}
