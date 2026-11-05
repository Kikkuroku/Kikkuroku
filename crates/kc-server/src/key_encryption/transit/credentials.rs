//! How the Transit engine learns who calls it.

use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use kc_crypto::Zeroizing;
use kc_model::Secret;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::time::Instant;
use url::Url;

use super::vocabulary::RENEWED_AFTER;
use super::{Failure, Server};
use crate::config::TransitPath;

/// Gives the tokens requests to the engine carry.
#[async_trait]
pub(super) trait Credentials: Send + Sync {
    /// The token for the next request.
    async fn token(&self, server: &Server) -> Result<Secret, Failure>;

    /// The server refused `token`: whether another token may do.
    async fn refused(&self, token: &Secret) -> bool;
}

/// The token in a file, read for every request, so that an agent may renew it.
pub(super) struct TokenFile(PathBuf);

impl TokenFile {
    pub(super) fn new(file: PathBuf) -> Self {
        Self(file)
    }
}

#[async_trait]
impl Credentials for TokenFile {
    async fn token(&self, _: &Server) -> Result<Secret, Failure> {
        let text = read(&self.0).await?;
        Ok(Secret::new(text.trim()))
    }

    async fn refused(&self, _: &Secret) -> bool {
        false
    }
}

/// Tokens the engine's server gives for the JWT in a file, at an auth method's `login`. A token
/// is kept until two thirds of its lease passed or the server refuses it.
pub(super) struct JwtLogin {
    login: Url,
    role: TransitPath,
    jwt_file: PathBuf,
    session: Mutex<Option<Session>>,
}

/// A token, and when to log in again.
struct Session {
    token: Secret,
    /// `None` for a token that does not expire.
    renew_at: Option<Instant>,
}

impl JwtLogin {
    pub(super) fn new(login: Url, role: TransitPath, jwt_file: PathBuf) -> Self {
        Self {
            login,
            role,
            jwt_file,
            session: Mutex::new(None),
        }
    }

    async fn logged_in(&self, server: &Server) -> Result<Session, Failure> {
        let jwt = read(&self.jwt_file).await?;
        let login = Login {
            role: self.role.as_str(),
            jwt: jwt.trim(),
        };
        let answer: LoginAnswer = server.post(&self.login, None, &login).await?;
        let (part, whole) = RENEWED_AFTER;
        let renewed_after =
            Duration::from_secs(answer.auth.lease_duration).saturating_mul(part) / whole;
        Ok(Session {
            token: Secret::new(answer.auth.client_token),
            renew_at: (answer.auth.lease_duration > 0)
                .then(|| Instant::now().checked_add(renewed_after))
                .flatten(),
        })
    }
}

#[async_trait]
impl Credentials for JwtLogin {
    async fn token(&self, server: &Server) -> Result<Secret, Failure> {
        let mut session = self.session.lock().await;
        let now = Instant::now();
        let current = session
            .as_ref()
            .filter(|session| session.renew_at.is_none_or(|renew_at| now < renew_at))
            .map(|session| session.token.clone());
        if let Some(token) = current {
            return Ok(token);
        }
        let fresh = self.logged_in(server).await?;
        let token = fresh.token.clone();
        *session = Some(fresh);
        Ok(token)
    }

    async fn refused(&self, token: &Secret) -> bool {
        let mut session = self.session.lock().await;
        if session
            .as_ref()
            .is_some_and(|session| &session.token == token)
        {
            *session = None;
        }
        true
    }
}

/// The text of `file`.
async fn read(file: &PathBuf) -> Result<Zeroizing<String>, Failure> {
    tokio::fs::read_to_string(file)
        .await
        .map(Zeroizing::new)
        .map_err(|error| Failure::Rejected(format!("{}: {error}", file.display())))
}

#[derive(Serialize)]
struct Login<'a> {
    role: &'a str,
    jwt: &'a str,
}

#[derive(Deserialize)]
struct LoginAnswer {
    auth: Auth,
}

#[derive(Deserialize)]
struct Auth {
    client_token: String,
    /// Seconds the token lives; 0 for a token that does not expire.
    lease_duration: u64,
}
