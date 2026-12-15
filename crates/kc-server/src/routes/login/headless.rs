use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, ORIGIN};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use kc_authn::Form;
use kc_core::{Dispatch, security_log};
use kc_login::headless::HeadlessStep;
use kc_login::{FormToken, Posted, Step};
use kc_model::{AuthenticationSessionId, Client, Secret};
use kc_oidc::vocabulary::param;
use kc_oidc::{Params, allowed_origins};

use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::routes::cookies::BrowserCookies;
use crate::routes::cors;
use crate::state::AppState;

use super::{Site, content};

/// Failures of the headless API that are not flow messages.
mod headless_error {
    pub(in crate::routes) const DISABLED: &str = "headless_login_disabled";
    pub(in crate::routes) const PKCE_REQUIRED: &str = "pkce_required";
    pub(in crate::routes) const MALFORMED: &str = "malformed_request";
    pub(in crate::routes) const FOREIGN_ORIGIN: &str = "foreign_origin";
}

/// Random bytes in a headless session token.
const HEADLESS_TOKEN_BYTES: usize = 32;

#[derive(serde::Serialize)]
pub(crate) struct HeadlessStarted {
    /// Proves the following requests continue this login; send it with every answer.
    session_token: String,
    #[serde(flatten)]
    step: HeadlessStep,
}

#[derive(serde::Deserialize)]
pub(crate) struct HeadlessAnswer {
    session: AuthenticationSessionId,
    session_token: String,
    /// The challenge the answer is to, as the challenge named itself.
    step: String,
    /// The token of that challenge.
    step_token: String,
    #[serde(default)]
    fields: std::collections::BTreeMap<String, String>,
}

fn headless_failure(status: StatusCode, error: &str) -> Response {
    (
        status,
        axum::Json(HeadlessStep::Failed {
            error: error.to_owned(),
        }),
    )
        .into_response()
}

/// The refusal of a request that names an origin other than the web origins of `client`; a
/// request without an origin (not a browser) is not refused here.
fn foreign_origin(headers: &HeaderMap, client: Option<&Client>) -> Option<Response> {
    let allowed = client.map(allowed_origins).unwrap_or_default();
    (headers.contains_key(ORIGIN) && cors::grant(headers, &allowed).is_empty()).then(|| {
        security_log::record(security_log::kind::FOREIGN_ORIGIN);
        headless_failure(StatusCode::FORBIDDEN, headless_error::FOREIGN_ORIGIN)
    })
}

/// Starts a login through the JSON API for a client that allows it, from the client's web
/// origins or from no origin at all; PKCE is mandatory. The client's origins may read the
/// answer.
pub(crate) async fn headless_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: RealmRequest,
    body: Result<
        axum::Json<std::collections::BTreeMap<String, String>>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Result<Response, ApiError> {
    let Ok(axum::Json(pairs)) = body else {
        return Ok(headless_failure(
            StatusCode::BAD_REQUEST,
            headless_error::MALFORMED,
        ));
    };
    let Ok(params) = Params::parse(pairs) else {
        return Ok(headless_failure(
            StatusCode::BAD_REQUEST,
            headless_error::MALFORMED,
        ));
    };
    let client = match params
        .get(param::CLIENT_ID)
        .and_then(|id| kc_model::ClientIdentifier::parse(id).ok())
    {
        Some(id) => {
            request
                .tx
                .clients()
                .get_by_client_id(request.realm.context(), &id)
                .await?
        }
        None => None,
    };
    if let Some(refusal) = foreign_origin(&headers, client.as_ref()) {
        return Ok(refusal);
    }
    let started = Box::pin(start(&state, request, &params, client.as_ref())).await;
    Ok(granted(&headers, client.as_ref(), started))
}

async fn start(
    state: &AppState,
    request: RealmRequest,
    params: &Params,
    client: Option<&Client>,
) -> Result<Response, ApiError> {
    let enabled = client
        .and_then(Client::oidc)
        .is_some_and(|settings| settings.headless_login == kc_model::HeadlessLogin::Enabled);
    if !enabled {
        return Ok(headless_failure(
            StatusCode::FORBIDDEN,
            headless_error::DISABLED,
        ));
    }
    if params.get(param::CODE_CHALLENGE).is_none() {
        return Ok(headless_failure(
            StatusCode::BAD_REQUEST,
            headless_error::PKCE_REQUIRED,
        ));
    }
    let site = Site::load(state, &request).await?;
    let token = kc_crypto::random_token(HEADLESS_TOKEN_BYTES).map_err(ApiError::from)?;
    let cookies = BrowserCookies {
        binding: Some(token.clone()),
        ..BrowserCookies::default()
    };
    let login = Box::pin(
        state
            .oidc()
            .login
            .authorize_headless(site.browser(request.tx.as_ref(), &cookies), params),
    )
    .await?;
    site.commit(request.tx).await?;
    let step = HeadlessStep::of(&login);
    futures::future::join_all(login.events.into_iter().map(Dispatch::send)).await;
    Ok(no_store_json(HeadlessStarted {
        session_token: token.expose().to_owned(),
        step,
    }))
}

/// Answers a challenge of a headless login, named by its step and proven by its token. A
/// request that names an origin is answered only for the origins of the login's client, once
/// the session token is proven, and only they may read the answer; a request without an
/// origin (not a browser) is judged by its tokens alone.
pub(crate) async fn headless_continue(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: RealmRequest,
    body: Result<axum::Json<HeadlessAnswer>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, ApiError> {
    let Ok(axum::Json(answer)) = body else {
        return Ok(headless_failure(
            StatusCode::BAD_REQUEST,
            headless_error::MALFORMED,
        ));
    };
    let Ok(step) = answer.step.parse::<Step>() else {
        return Ok(headless_failure(
            StatusCode::BAD_REQUEST,
            headless_error::MALFORMED,
        ));
    };
    let client = login_client(&request, answer.session, &answer.session_token).await?;
    if let Some(refusal) = foreign_origin(&headers, client.as_ref()) {
        return Ok(refusal);
    }
    let answered = Box::pin(answer_challenge(&state, request, answer, step)).await;
    Ok(granted(&headers, client.as_ref(), answered))
}

async fn answer_challenge(
    state: &AppState,
    request: RealmRequest,
    answer: HeadlessAnswer,
    step: Step,
) -> Result<Response, ApiError> {
    let site = Site::load(state, &request).await?;
    let cookies = BrowserCookies {
        binding: Some(Secret::new(answer.session_token)),
        ..BrowserCookies::default()
    };
    let login = Box::pin(state.oidc().login.answer(
        site.browser(request.tx.as_ref(), &cookies),
        answer.session,
        &Posted {
            step,
            token: FormToken::new(answer.step_token),
        },
        Form::new(answer.fields),
    ))
    .await?;
    site.commit(request.tx).await?;
    let step = HeadlessStep::of(&login);
    futures::future::join_all(login.events.into_iter().map(Dispatch::send)).await;
    Ok(no_store_json(step))
}

/// The client of the login `session` that `token` proves, while it lasts: a caller without the
/// token learns nothing of the login, not even whether it exists.
async fn login_client(
    request: &RealmRequest,
    session: AuthenticationSessionId,
    token: &str,
) -> Result<Option<Client>, ApiError> {
    let context = request.realm.context();
    match request
        .tx
        .authentication_sessions()
        .get(context, session, Utc::now())
        .await?
        .filter(|session| kc_crypto::verify_secret(&session.browser, token))
    {
        Some(session) => Ok(request.tx.clients().get(context, session.client_id).await?),
        None => Ok(None),
    }
}

/// `answer`, readable from `client`'s origins.
fn granted(
    headers: &HeaderMap,
    client: Option<&Client>,
    answer: Result<Response, ApiError>,
) -> Response {
    let allowed = client.map(allowed_origins).unwrap_or_default();
    let response = answer.unwrap_or_else(IntoResponse::into_response);
    cors::with_headers(response, cors::grant(headers, &allowed))
}

fn no_store_json(body: impl serde::Serialize) -> Response {
    (
        [(
            CACHE_CONTROL,
            const { HeaderValue::from_static(content::NO_STORE) },
        )],
        axum::Json(body),
    )
        .into_response()
}
