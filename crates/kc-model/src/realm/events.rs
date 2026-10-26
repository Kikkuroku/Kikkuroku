use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::names::ProviderId;
use crate::serde_util;

/// Listeners and sinks receive all events, independently of storage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSettings {
    /// The listeners and sinks the realm's events go to.
    pub listeners: BTreeSet<ProviderId>,
    /// `None`: login events are not stored.
    pub login_events: Option<LoginEventStorage>,
    /// `None`: admin events are not stored.
    pub admin_events: Option<AdminEventStorage>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginEventStorage {
    #[serde(with = "serde_util::option_secs")]
    pub expiration: Option<Duration>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminEventStorage {
    pub include_representation: bool,
    #[serde(with = "serde_util::option_secs")]
    pub expiration: Option<Duration>,
}
