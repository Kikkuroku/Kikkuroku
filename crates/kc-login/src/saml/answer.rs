use chrono::TimeDelta;
use kc_authn::Message;
use kc_crypto::random_token;
use kc_model::{Client, Mapping, ProtocolMapper, SamlAuthnRequest, StringMap, TokenTarget, User};
use kc_oidc::authorize::{AuthorizationResponse, SignedIn};
use kc_oidc::grant::{GrantContext, UNCHECKED, load_subject, mappers};
use kc_oidc::organization::OrganizationSelection;
use kc_oidc::{MapperRegistry, Reason};
use kc_saml::vocabulary::{ID_PREFIX, UNSPECIFIED_CONTEXT};
use kc_saml::{
    Assertion, Authentication, NameId, Outgoing, Status, StatusCode, StatusDetail,
    mapped_attributes,
};

use crate::error::LoginResult;
use crate::service::{Browser, Outcome};

use super::RANDOM_BYTES;
use super::send::send;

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
        accounts: &UNCHECKED,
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

pub(super) fn failure(code: StatusCode, detail: StatusDetail) -> Status {
    Status::Failure {
        code,
        detail: Some(detail),
        message: None,
    }
}

/// How the browser takes `outgoing` to the provider.
pub(super) fn answered(outgoing: Outgoing) -> AuthorizationResponse {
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
pub(super) fn message_id() -> LoginResult<String> {
    Ok([ID_PREFIX, random_token(RANDOM_BYTES)?.expose()].concat())
}
