//! The keys requests to KMS are signed with.

use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use kc_model::Secret;
use tokio::sync::Mutex;
use tokio::time::Instant;

use super::failure::Failure;
use super::service::Service;
use super::sts::assume_role;
use super::vocabulary::RENEWED_AFTER;
use crate::config::AwsName;

/// An access key, and the token of temporary ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Keys {
    pub(super) access_key_id: Secret,
    pub(super) secret_access_key: Secret,
    pub(super) session_token: Option<Secret>,
}

/// Gives the keys requests are signed with.
#[async_trait]
pub(super) trait Credentials: Send + Sync {
    /// The keys for the next request, as of `now`.
    async fn keys(&self, now: DateTime<Utc>) -> Result<Keys, Failure>;

    /// The service refused `keys`: whether other keys may do.
    async fn refused(&self, keys: &Keys) -> bool;
}

/// Keys from the configuration.
pub(super) struct StaticKeys(pub(super) Keys);

#[async_trait]
impl Credentials for StaticKeys {
    async fn keys(&self, _: DateTime<Utc>) -> Result<Keys, Failure> {
        Ok(self.0.clone())
    }

    async fn refused(&self, _: &Keys) -> bool {
        false
    }
}

/// Temporary keys of a role, assumed with the web identity token in a file; kept until two
/// thirds of their life passed or KMS refuses them.
pub(super) struct WebIdentity {
    sts: Service,
    role: AwsName,
    session_name: AwsName,
    token_file: PathBuf,
    session: Mutex<Option<Session>>,
}

/// Temporary keys, and when to assume the role again.
struct Session {
    keys: Keys,
    renew_at: Instant,
}

impl WebIdentity {
    pub(super) fn new(
        sts: Service,
        role: AwsName,
        session_name: AwsName,
        token_file: PathBuf,
    ) -> Self {
        Self {
            sts,
            role,
            session_name,
            token_file,
            session: Mutex::new(None),
        }
    }
}

#[async_trait]
impl Credentials for WebIdentity {
    async fn keys(&self, now: DateTime<Utc>) -> Result<Keys, Failure> {
        let mut session = self.session.lock().await;
        let current = session
            .as_ref()
            .filter(|session| Instant::now() < session.renew_at)
            .map(|session| session.keys.clone());
        if let Some(keys) = current {
            return Ok(keys);
        }
        let token = tokio::fs::read_to_string(&self.token_file)
            .await
            .map(kc_crypto::Zeroizing::new)
            .map_err(|error| {
                Failure::Rejected(format!("{}: {error}", self.token_file.display()))
            })?;
        let assumed =
            assume_role(&self.sts, &self.role, &self.session_name, token.trim(), now).await?;
        let keys = assumed.keys.clone();
        *session = Some(Session {
            keys: assumed.keys,
            renew_at: renewal_at(assumed.expiration, now, Instant::now()),
        });
        Ok(keys)
    }

    async fn refused(&self, keys: &Keys) -> bool {
        let mut session = self.session.lock().await;
        if session
            .as_ref()
            .is_some_and(|session| &session.keys == keys)
        {
            *session = None;
        }
        true
    }
}

/// When keys expiring at `expiration` are renewed, the time being `now` and the instant
/// `instant`: once two thirds of their remaining life passed.
fn renewal_at(expiration: DateTime<Utc>, now: DateTime<Utc>, instant: Instant) -> Instant {
    let (part, whole) = RENEWED_AFTER;
    let life = expiration
        .signed_duration_since(now)
        .to_std()
        .unwrap_or(Duration::ZERO);
    instant
        .checked_add(
            life.saturating_mul(part)
                .checked_div(whole)
                .unwrap_or(Duration::ZERO),
        )
        .unwrap_or(instant)
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::*;

    #[test]
    fn keys_are_renewed_after_two_thirds_of_their_life() {
        let now = Utc::now();
        let instant = Instant::now();
        assert_eq!(
            renewal_at(now + TimeDelta::hours(3), now, instant),
            instant + Duration::from_secs(2 * 3600)
        );
        assert_eq!(
            renewal_at(now - TimeDelta::minutes(1), now, instant),
            instant,
            "expired keys are renewed right away"
        );
    }
}
