//! The load test against a server seeded by `kc-load-seed`, with goose's options (`--host`,
//! `--users`, `--increase-rate`, `--run-time`, `--report-file`). Writes `summary.json` and
//! `requests.csv` into the directory `KC_LOAD_RESULTS` names and fails when a request breaks
//! the thresholds.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use goose::goose::GooseResponse;
use goose::prelude::*;
use kc_load::mix::Mix;
use kc_load::summary::{Summary, Thresholds};
use kc_load::table;
use kc_load::vocabulary::{
    ADMIN, ADMIN_SECRET, APP, PASSWORD, REALM, REDIRECT_URI, RESOURCE, SERVICE, SERVICE_SECRET,
    param, path, request,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const RESULTS: &str = "KC_LOAD_RESULTS";
const SUMMARY_FILE: &str = "summary.json";
const TABLE_FILE: &str = "requests.csv";
const VERIFIER: &str = "a-pkce-verifier-of-the-load-tests-at-least-43-characters-long";
const AUTHORIZED: &str = "authorized";
const LINE_BREAK: &str = "\n";

/// The tenant and user a load test user plays, and the tokens it holds.
#[derive(Debug, Clone)]
struct Session {
    tenant: String,
    user: String,
    service_token: Option<String>,
    admin_token: Option<String>,
    refresh_token: Option<String>,
}

#[tokio::main]
async fn main() -> ExitCode {
    match Box::pin(run()).await {
        Ok(violations) if violations.is_empty() => ExitCode::SUCCESS,
        Ok(violations) => {
            eprintln!("{}", violations.join(LINE_BREAK));
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let scenario = |name: &str, weight: usize, transaction| -> Result<Scenario, GooseError> {
        Ok(scenario!(name)
            .set_weight(weight)?
            .register_transaction(transaction!(assigned).set_on_start())
            .register_transaction(transaction))
    };
    let metrics = GooseAttack::initialize()?
        .register_scenario(scenario(
            "client credentials",
            3,
            transaction!(client_credentials),
        )?)
        .register_scenario(scenario("introspection", 3, transaction!(introspection))?)
        .register_scenario(scenario("login", 1, transaction!(login))?)
        .register_scenario(scenario("refresh", 2, transaction!(refresh))?)
        .register_scenario(scenario("admin search", 1, transaction!(admin_search))?)
        .register_scenario(scenario("uma decision", 2, transaction!(uma_decision))?)
        .execute();
    let metrics = Box::pin(metrics).await?;
    let mix = Mix::from_env();
    let summary = Summary::of(&metrics, mix.tenants, mix.users);
    if let Some(directory) = env::var_os(RESULTS).map(PathBuf::from) {
        tokio::fs::create_dir_all(&directory).await?;
        tokio::fs::write(
            directory.join(SUMMARY_FILE),
            serde_json::to_vec_pretty(&summary)?,
        )
        .await?;
        tokio::fs::write(directory.join(TABLE_FILE), table::csv(&summary)).await?;
    }
    Ok(summary.violations(Thresholds::from_env()))
}

#[expect(
    clippy::unnecessary_box_returns,
    reason = "goose's transaction results box their errors"
)]
fn failed(message: impl Into<String>) -> Box<TransactionError> {
    Box::new(TransactionError::Custom(message.into()))
}

fn session(user: &GooseUser) -> Result<Session, Box<TransactionError>> {
    user.get_session_data::<Session>()
        .cloned()
        .ok_or_else(|| failed("no session"))
}

fn realm_path(tenant: &str, below: &str) -> String {
    format!("/t/{tenant}/realms/{REALM}{below}")
}

/// Assigns the user its tenant and user, once.
#[expect(
    clippy::unused_async,
    reason = "goose transactions are async functions"
)]
async fn assigned(user: &mut GooseUser) -> TransactionResult {
    let (tenant, name) = Mix::from_env().assigned(user.weighted_users_index);
    user.set_session_data(Session {
        tenant,
        user: name,
        service_token: None,
        admin_token: None,
        refresh_token: None,
    });
    Ok(())
}

/// Sends `builder` as the request `name` to `path`.
async fn send(
    user: &mut GooseUser,
    name: &str,
    path: &str,
    method: GooseMethod,
    builder: impl FnOnce(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
) -> Result<GooseResponse, Box<TransactionError>> {
    let request = GooseRequest::builder()
        .method(method)
        .path(path)
        .name(name)
        .set_request_builder(builder(user.get_request_builder(&method, path)?))
        .build();
    user.request(request).await
}

/// The JSON body of a successful response.
async fn json_of(response: GooseResponse) -> Result<Value, Box<TransactionError>> {
    match response.response {
        Ok(answer) if answer.status().is_success() => answer
            .json::<Value>()
            .await
            .map_err(|error| failed(error.to_string())),
        Ok(answer) => Err(failed(format!("answered {}", answer.status()))),
        Err(error) => Err(failed(error.to_string())),
    }
}

fn text(body: &Value, member: &str) -> Result<String, Box<TransactionError>> {
    body.get(member)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| failed(format!("no {member}")))
}

/// A client credentials token of `client`.
async fn client_token(
    user: &mut GooseUser,
    tenant: &str,
    client: &str,
    secret: &str,
) -> Result<String, Box<TransactionError>> {
    let params = [
        (param::GRANT_TYPE, param::CLIENT_CREDENTIALS),
        (param::CLIENT_ID, client),
        (param::CLIENT_SECRET, secret),
    ];
    let path = realm_path(tenant, path::TOKEN);
    let response = send(
        user,
        request::CLIENT_CREDENTIALS,
        &path,
        GooseMethod::Post,
        |builder| builder.form(&params),
    )
    .await?;
    text(&json_of(response).await?, param::ACCESS_TOKEN)
}

async fn client_credentials(user: &mut GooseUser) -> TransactionResult {
    let session = session(user)?;
    let token = client_token(user, &session.tenant, SERVICE, SERVICE_SECRET).await?;
    user.set_session_data(Session {
        service_token: Some(token),
        ..session
    });
    Ok(())
}

async fn introspection(user: &mut GooseUser) -> TransactionResult {
    let session = session(user)?;
    let token = if let Some(token) = &session.service_token {
        token.clone()
    } else {
        let token = client_token(user, &session.tenant, SERVICE, SERVICE_SECRET).await?;
        user.set_session_data(Session {
            service_token: Some(token.clone()),
            ..session.clone()
        });
        token
    };
    let params = [
        (param::TOKEN, token.as_str()),
        (param::CLIENT_ID, SERVICE),
        (param::CLIENT_SECRET, SERVICE_SECRET),
    ];
    let path = realm_path(&session.tenant, path::INTROSPECT);
    let response = send(
        user,
        request::INTROSPECTION,
        &path,
        GooseMethod::Post,
        |builder| builder.form(&params),
    )
    .await?;
    json_of(response).await.map(drop)
}

/// Signs the user in through the headless API and exchanges the code; the refresh token.
async fn signed_in(
    user: &mut GooseUser,
    session: &Session,
) -> Result<String, Box<TransactionError>> {
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()));
    let start = json!({
        "client_id": APP,
        "response_type": "code",
        "redirect_uri": REDIRECT_URI,
        "scope": "openid",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    });
    let started_at = realm_path(&session.tenant, path::HEADLESS_START);
    let started = json_of(
        send(
            user,
            request::LOGIN_START,
            &started_at,
            GooseMethod::Post,
            |builder| builder.json(&start),
        )
        .await?,
    )
    .await?;
    let answer = json!({
        "session": started.get("session").cloned().unwrap_or(Value::Null),
        "session_token": started.get("session_token").cloned().unwrap_or(Value::Null),
        "fields": {"username": session.user, "password": PASSWORD},
    });
    let continued_at = realm_path(&session.tenant, path::HEADLESS_CONTINUE);
    let done = json_of(
        send(
            user,
            request::LOGIN_CREDENTIALS,
            &continued_at,
            GooseMethod::Post,
            |builder| builder.json(&answer),
        )
        .await?,
    )
    .await?;
    if done.get("status").and_then(Value::as_str) != Some(AUTHORIZED) {
        return Err(failed(format!("login ended as {done}")));
    }
    let code = text(&done, param::CODE)?;
    let params = [
        (param::GRANT_TYPE, param::AUTHORIZATION_CODE),
        (param::CLIENT_ID, APP),
        (param::CODE, code.as_str()),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::CODE_VERIFIER, VERIFIER),
    ];
    let token_at = realm_path(&session.tenant, path::TOKEN);
    let tokens = json_of(
        send(
            user,
            request::CODE_EXCHANGE,
            &token_at,
            GooseMethod::Post,
            |builder| builder.form(&params),
        )
        .await?,
    )
    .await?;
    text(&tokens, param::REFRESH_TOKEN)
}

async fn login(user: &mut GooseUser) -> TransactionResult {
    let session = session(user)?;
    let refresh_token = signed_in(user, &session).await?;
    user.set_session_data(Session {
        refresh_token: Some(refresh_token),
        ..session
    });
    Ok(())
}

async fn refresh(user: &mut GooseUser) -> TransactionResult {
    let session = session(user)?;
    let current = match &session.refresh_token {
        Some(token) => token.clone(),
        None => signed_in(user, &session).await?,
    };
    let params = [
        (param::GRANT_TYPE, param::REFRESH_TOKEN),
        (param::CLIENT_ID, APP),
        (param::REFRESH_TOKEN, current.as_str()),
    ];
    let path = realm_path(&session.tenant, path::TOKEN);
    let tokens = json_of(
        send(
            user,
            request::REFRESH,
            &path,
            GooseMethod::Post,
            |builder| builder.form(&params),
        )
        .await?,
    )
    .await?;
    user.set_session_data(Session {
        refresh_token: Some(text(&tokens, param::REFRESH_TOKEN)?),
        ..session
    });
    Ok(())
}

async fn admin_search(user: &mut GooseUser) -> TransactionResult {
    let session = session(user)?;
    let token = if let Some(token) = &session.admin_token {
        token.clone()
    } else {
        let token = client_token(user, &session.tenant, ADMIN, ADMIN_SECRET).await?;
        user.set_session_data(Session {
            admin_token: Some(token.clone()),
            ..session.clone()
        });
        token
    };
    let path = format!(
        "/t/{}/admin/v1/realms/{REALM}/users?search={}",
        session.tenant, session.user
    );
    let response = send(
        user,
        request::ADMIN_SEARCH,
        &path,
        GooseMethod::Get,
        |builder| builder.bearer_auth(&token),
    )
    .await?;
    json_of(response).await.map(drop)
}

async fn uma_decision(user: &mut GooseUser) -> TransactionResult {
    let session = session(user)?;
    let params = [
        (param::GRANT_TYPE, param::UMA_TICKET),
        (param::CLIENT_ID, SERVICE),
        (param::CLIENT_SECRET, SERVICE_SECRET),
        (param::PERMISSION, RESOURCE),
        (param::RESPONSE_MODE, param::DECISION),
    ];
    let path = realm_path(&session.tenant, path::TOKEN);
    let response = send(
        user,
        request::UMA_DECISION,
        &path,
        GooseMethod::Post,
        |builder| builder.form(&params),
    )
    .await?;
    json_of(response).await.map(drop)
}
