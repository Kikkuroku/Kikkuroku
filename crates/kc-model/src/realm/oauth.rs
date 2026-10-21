use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::serde_util;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthPolicies {
    pub ciba: CibaPolicy,
    pub par: ParPolicy,
    pub device: DeviceGrantPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CibaPolicy {
    pub delivery_mode: CibaDeliveryMode,
    #[serde(with = "serde_util::secs")]
    pub expires_in: Duration,
    #[serde(with = "serde_util::secs")]
    pub interval: Duration,
}

impl Default for CibaPolicy {
    fn default() -> Self {
        Self {
            delivery_mode: CibaDeliveryMode::default(),
            expires_in: Duration::from_secs(120),
            interval: Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CibaDeliveryMode {
    #[default]
    Poll,
    Ping,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParPolicy {
    #[serde(with = "serde_util::secs")]
    pub request_uri_lifespan: Duration,
}

impl Default for ParPolicy {
    fn default() -> Self {
        Self {
            request_uri_lifespan: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceGrantPolicy {
    #[serde(with = "serde_util::secs")]
    pub code_lifespan: Duration,
    #[serde(with = "serde_util::secs")]
    pub polling_interval: Duration,
}

impl Default for DeviceGrantPolicy {
    fn default() -> Self {
        Self {
            code_lifespan: Duration::from_secs(600),
            polling_interval: Duration::from_secs(5),
        }
    }
}
