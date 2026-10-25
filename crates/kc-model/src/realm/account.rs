use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::duration::minutes;
use crate::names::AcrValue;
use crate::serde_util;

const DEFAULT_REAUTHENTICATION: Duration = minutes(5);

/// What the account API asks of users before sensitive operations, such as removing a
/// credential or deleting the account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSettings {
    /// The user must have authenticated at most this long ago in the token's session.
    #[serde(with = "serde_util::secs")]
    pub reauthentication: Duration,
    /// …and have reached at least the level this `acr` value stands for, when set.
    pub level: Option<AcrValue>,
}

impl Default for AccountSettings {
    fn default() -> Self {
        Self {
            reauthentication: DEFAULT_REAUTHENTICATION,
            level: None,
        }
    }
}
