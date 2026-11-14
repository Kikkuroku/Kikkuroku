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

use super::failure::Failure;
use super::server::Server;
use super::vocabulary::RENEWED_AFTER;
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
        Ok(Session {
            token: Secret::new(answer.auth.client_token),
            renew_at: renewal_at(answer.auth.lease_duration, Instant::now()),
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

/// When a token leased for `lease_secs` from `now` is renewed: once two thirds of the lease
/// passed; `None` for a token that does not expire, or whose renewal lies past any instant.
fn renewal_at(lease_secs: u64, now: Instant) -> Option<Instant> {
    let (part, whole) = RENEWED_AFTER;
    let after = Duration::from_secs(lease_secs)
        .saturating_mul(part)
        .checked_div(whole)
        .unwrap_or(Duration::ZERO);
    (lease_secs > 0).then(|| now.checked_add(after)).flatten()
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

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    #[test]
    fn tokens_are_renewed_after_two_thirds_of_their_lease() {
        let now = Instant::now();
        assert_eq!(renewal_at(0, now), None, "a token that does not expire");
        assert_eq!(renewal_at(3, now), Some(now + Duration::from_secs(2)));
        assert_eq!(renewal_at(3600, now), Some(now + Duration::from_secs(2400)));
        assert!(
            renewal_at(u64::MAX, now).is_none_or(|at| at > now),
            "far ahead, or never when no instant is that far"
        );
    }

    #[tokio::test]
    async fn token_files_are_read_trimmed_and_missing_ones_refused() {
        let file = std::env::temp_dir().join(Uuid::now_v7().to_string());
        tokio::fs::write(&file, "s.token\n").await.unwrap();
        assert_eq!(read(&file).await.unwrap().trim(), "s.token");
        tokio::fs::remove_file(&file).await.unwrap();
        assert!(matches!(read(&file).await, Err(Failure::Rejected(_))));
    }

    #[tokio::test]
    async fn a_refused_token_ends_its_session_and_a_new_login_may_do() {
        let login = JwtLogin::new(
            Url::parse("https://openbao.example/v1/auth/kubernetes/login").unwrap(),
            TransitPath::try_from("kikkuroku".to_owned()).unwrap(),
            PathBuf::from("/run/jwt"),
        );
        let token = Secret::new("s.old");
        *login.session.lock().await = Some(Session {
            token: token.clone(),
            renew_at: None,
        });
        assert!(login.refused(&Secret::new("s.other")).await);
        assert!(
            login.session.lock().await.is_some(),
            "another token leaves it"
        );
        assert!(login.refused(&token).await);
        assert!(login.session.lock().await.is_none());
    }
}
