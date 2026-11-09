use std::time::Duration;

use chrono::TimeDelta;
use kc_model::realm::UpdaterContext;
use kc_model::{Client, ClientAuthentication, ClientSecret, StoredSecret, Timestamp};

use super::executor::PolicyExecutor;
use super::{PolicyEvent, Setup};

pub(super) struct SecretRotation {
    pub(super) lifespan: Duration,
    pub(super) grace_period: Duration,
    pub(super) renewal_window: Duration,
}

impl SecretRotation {
    /// `secret` with an expiry, or replaced by `setup`'s fresh secret when it has expired or,
    /// in dynamic client updates, expires within the renewal window. Unchanged when the periods
    /// overflow timestamps.
    fn renewed(&self, secret: ClientSecret, setup: &Setup<'_>) -> ClientSecret {
        let now = setup.now;
        let renewing = setup.context == UpdaterContext::RegistrationAccessToken;
        let Some(expiry) = later(now, self.lifespan) else {
            return secret;
        };
        let fresh = StoredSecret {
            hash: setup.fresh_secret.clone(),
            expires_at: Some(expiry),
        };
        match secret.current.expires_at {
            None => ClientSecret {
                current: StoredSecret {
                    expires_at: Some(expiry),
                    ..secret.current
                },
                ..secret
            },
            Some(expires_at) if expires_at <= now => ClientSecret {
                current: fresh,
                ..secret
            },
            Some(expires_at)
                if renewing
                    && earlier(expires_at, self.renewal_window).is_some_and(|at| at <= now) =>
            {
                match later(now, self.grace_period) {
                    Some(grace_until) => secret.rotate(fresh, grace_until),
                    None => secret,
                }
            }
            Some(_) => secret,
        }
    }
}

impl PolicyExecutor for SecretRotation {
    fn configured(&self, client: Client, setup: &Setup<'_>) -> Client {
        match client.authentication.clone() {
            ClientAuthentication::ClientSecret(secret) => client.with_authentication(
                ClientAuthentication::ClientSecret(self.renewed(secret, setup)),
            ),
            _ => client,
        }
    }

    fn check(&self, _: &PolicyEvent<'_>) -> Result<(), &'static str> {
        Ok(())
    }
}

fn later(at: Timestamp, period: Duration) -> Option<Timestamp> {
    TimeDelta::from_std(period)
        .ok()
        .and_then(|period| at.checked_add_signed(period))
}

fn earlier(at: Timestamp, period: Duration) -> Option<Timestamp> {
    TimeDelta::from_std(period)
        .ok()
        .and_then(|period| at.checked_sub_signed(period))
}
