use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::duration::{days, hours, minutes};
use crate::serde_util;

const DEFAULT_SSO_IDLE: Duration = minutes(30);
const DEFAULT_SSO_MAX_LIFESPAN: Duration = hours(10);
const DEFAULT_OFFLINE_IDLE: Duration = days(30);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSettings {
    pub sso: SessionLimits,
    pub remember_me: RememberMe,
    pub offline: OfflineSessionLimits,
    /// Limits of client sessions; unset values fall back to [`SessionSettings::sso`].
    pub client: ClientSessionLimits,
    /// Limits of offline client sessions; unset values fall back to
    /// [`SessionSettings::offline`].
    pub client_offline: ClientSessionLimits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionLimits {
    #[serde(with = "serde_util::secs")]
    pub idle: Duration,
    #[serde(with = "serde_util::secs")]
    pub max_lifespan: Duration,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            idle: DEFAULT_SSO_IDLE,
            max_lifespan: DEFAULT_SSO_MAX_LIFESPAN,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RememberMe {
    #[default]
    Disabled,
    Enabled(SessionLimits),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineSessionLimits {
    #[serde(with = "serde_util::secs")]
    pub idle: Duration,
    /// `None`: offline sessions live as long as they are used.
    #[serde(with = "serde_util::option_secs")]
    pub max_lifespan: Option<Duration>,
}

impl Default for OfflineSessionLimits {
    fn default() -> Self {
        Self {
            idle: DEFAULT_OFFLINE_IDLE,
            max_lifespan: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientSessionLimits {
    #[serde(with = "serde_util::option_secs")]
    pub idle: Option<Duration>,
    #[serde(with = "serde_util::option_secs")]
    pub max_lifespan: Option<Duration>,
}

impl ClientSessionLimits {
    /// Effective limits given the parent session's limits; a client session never outlives
    /// its parent.
    #[must_use]
    pub fn resolve(self, parent: SessionLimits) -> SessionLimits {
        SessionLimits {
            idle: self.idle.map_or(parent.idle, |idle| idle.min(parent.idle)),
            max_lifespan: self
                .max_lifespan
                .map_or(parent.max_lifespan, |max| max.min(parent.max_lifespan)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_limits_fall_back_to_and_never_exceed_parent() {
        let parent = SessionLimits::default();
        assert_eq!(ClientSessionLimits::default().resolve(parent), parent);
        let client = ClientSessionLimits {
            idle: Some(Duration::from_secs(60)),
            max_lifespan: Some(Duration::MAX),
        };
        let resolved = client.resolve(parent);
        assert_eq!(resolved.idle, Duration::from_secs(60));
        assert_eq!(resolved.max_lifespan, parent.max_lifespan);
    }
}
