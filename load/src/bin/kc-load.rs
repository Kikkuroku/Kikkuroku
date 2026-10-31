//! The load test against a server seeded by `kc-load-seed`, with goose's options (`--host`,
//! `--users`, `--increase-rate`, `--run-time`, `--report-file`). `KC_LOAD_SERVER` names the
//! server (`kikkuroku` or `keycloak`). Writes `summary.json` and `requests.csv` into the
//! directory `KC_LOAD_RESULTS` names and fails when a request breaks the thresholds.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use goose::prelude::*;
use kc_load::http::{Session, failed, json_of, send, text};
use kc_load::mix::Mix;
use kc_load::server::{self, Server};
use kc_load::summary::{Summary, Thresholds};
use kc_load::table;
use kc_load::vocabulary::{
    ADMIN, ADMIN_SECRET, APP, REDIRECT_URI, RESOURCE, SERVICE, SERVICE_SECRET, param, path, request,
};
use reqwest::redirect::Policy;
use sha2::{Digest, Sha256};

const RESULTS: &str = "KC_LOAD_RESULTS";
const SUMMARY_FILE: &str = "summary.json";
const TABLE_FILE: &str = "requests.csv";
const VERIFIER: &str = "a-pkce-verifier-of-the-load-tests-at-least-43-characters-long";
const LINE_BREAK: &str = "\n";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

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
    server::from_env()?;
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

fn target() -> Result<&'static dyn Server, Box<TransactionError>> {
    server::from_env().map_err(failed)
}

fn session(user: &GooseUser) -> Result<Session, Box<TransactionError>> {
    user.get_session_data::<Session>()
        .cloned()
        .ok_or_else(|| failed("no session"))
}

/// Assigns the user its tenant and user, once, and a client that neither follows redirects nor
/// keeps cookies: every login presents its credentials.
async fn assigned(user: &mut GooseUser) -> TransactionResult {
    let (tenant, name) = Mix::from_env().assigned(user.weighted_users_index);
    user.set_session_data(Session::new(tenant, name));
    user.set_client_builder(
        reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT),
    )
    .await
    .map_err(Box::new)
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
    let path = target()?.realm_path(tenant, path::TOKEN);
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
    let path = target()?.realm_path(&session.tenant, path::INTROSPECT);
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

/// Signs the user in and exchanges the code; the refresh token.
async fn signed_in(
    user: &mut GooseUser,
    session: &Session,
) -> Result<String, Box<TransactionError>> {
    let server = target()?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()));
    let code = server.authorization_code(user, session, &challenge).await?;
    let params = [
        (param::GRANT_TYPE, param::AUTHORIZATION_CODE),
        (param::CLIENT_ID, APP),
        (param::CODE, code.as_str()),
        (param::REDIRECT_URI, REDIRECT_URI),
        (param::CODE_VERIFIER, VERIFIER),
    ];
    let token_at = server.realm_path(&session.tenant, path::TOKEN);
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
    let path = target()?.realm_path(&session.tenant, path::TOKEN);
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
    let path = target()?.user_search(&session.tenant, &session.user);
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
        (param::AUDIENCE, SERVICE),
        (param::PERMISSION, RESOURCE),
        (param::RESPONSE_MODE, param::DECISION),
    ];
    let path = target()?.realm_path(&session.tenant, path::TOKEN);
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
