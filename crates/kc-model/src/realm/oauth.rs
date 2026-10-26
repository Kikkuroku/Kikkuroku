use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::duration::{minutes, seconds};
use crate::serde_util;

const DEFAULT_CIBA_EXPIRES_IN: Duration = minutes(2);
const DEFAULT_CIBA_INTERVAL: Duration = seconds(5);
const DEFAULT_PAR_REQUEST_URI_LIFESPAN: Duration = minutes(1);
const DEFAULT_DEVICE_CODE_LIFESPAN: Duration = minutes(10);
const DEFAULT_DEVICE_POLLING_INTERVAL: Duration = seconds(5);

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
            expires_in: DEFAULT_CIBA_EXPIRES_IN,
            interval: DEFAULT_CIBA_INTERVAL,
        }
    }
}

#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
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
            request_uri_lifespan: DEFAULT_PAR_REQUEST_URI_LIFESPAN,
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
            code_lifespan: DEFAULT_DEVICE_CODE_LIFESPAN,
            polling_interval: DEFAULT_DEVICE_POLLING_INTERVAL,
        }
    }
}
