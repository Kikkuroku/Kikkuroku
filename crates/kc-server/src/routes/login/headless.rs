use axum::extract::State;
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use kc_authn::Form;
use kc_core::Dispatch;
use kc_login::headless::HeadlessStep;
use kc_model::{AuthenticationSessionId, Secret};
use kc_oidc::Params;
use kc_oidc::vocabulary::param;

use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::routes::cookies::BrowserCookies;
use crate::state::AppState;

use super::{Site, content};

/// Failures of the headless API that are not flow messages.
mod headless_error {
    pub(in crate::routes) const DISABLED: &str = "headless_login_disabled";
    pub(in crate::routes) const PKCE_REQUIRED: &str = "pkce_required";
    pub(in crate::routes) const MALFORMED: &str = "malformed_request";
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

/// Starts a login through the JSON API for a client that allows it; PKCE is mandatory.
pub(crate) async fn headless_start(
    State(state): State<AppState>,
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
    let enabled = client
        .as_ref()
        .and_then(kc_model::Client::oidc)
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
    let site = Site::load(&state, &request).await?;
    let token = kc_crypto::random_token(HEADLESS_TOKEN_BYTES).map_err(ApiError::from)?;
    let cookies = BrowserCookies {
        binding: Some(token.clone()),
        ..BrowserCookies::default()
    };
    let login = Box::pin(
        state
            .oidc()
            .login
            .authorize(site.browser(request.tx.as_ref(), &cookies), &params),
    )
    .await?;
    request.tx.commit().await?;
    let step = HeadlessStep::of(&login);
    futures::future::join_all(login.events.into_iter().map(Dispatch::send)).await;
    Ok(no_store_json(HeadlessStarted {
        session_token: token.expose().to_owned(),
        step,
    }))
}

/// Answers the current challenge of a headless login.
pub(crate) async fn headless_continue(
    State(state): State<AppState>,
    request: RealmRequest,
    body: Result<axum::Json<HeadlessAnswer>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, ApiError> {
    let Ok(axum::Json(answer)) = body else {
        return Ok(headless_failure(
            StatusCode::BAD_REQUEST,
            headless_error::MALFORMED,
        ));
    };
    let site = Site::load(&state, &request).await?;
    let cookies = BrowserCookies {
        binding: Some(Secret::new(answer.session_token)),
        ..BrowserCookies::default()
    };
    let login = Box::pin(state.oidc().login.answer(
        site.browser(request.tx.as_ref(), &cookies),
        answer.session,
        Form::new(answer.fields),
    ))
    .await?;
    request.tx.commit().await?;
    let step = HeadlessStep::of(&login);
    futures::future::join_all(login.events.into_iter().map(Dispatch::send)).await;
    Ok(no_store_json(step))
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
