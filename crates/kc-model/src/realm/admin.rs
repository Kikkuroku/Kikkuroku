use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::names::AcrValue;
use crate::serde_util;

/// What the admin API asks of the realm's administrators before they change anything through
/// it; nothing by default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSettings {
    pub step_up: Option<StepUpPolicy>,
}

/// An authentication at most `reauthentication` old in the token's session, reaching the
/// level of `level` within that time when set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpPolicy {
    #[serde(with = "serde_util::secs")]
    pub reauthentication: Duration,
    pub level: Option<AcrValue>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_settings_ask_for_nothing_by_default_and_keep_their_policy() {
        assert_eq!(AdminSettings::default().step_up, None);
        let settings = AdminSettings {
            step_up: Some(StepUpPolicy {
                reauthentication: Duration::from_secs(300),
                level: Some(AcrValue::parse("2").unwrap()),
            }),
        };
        let json = serde_json::to_value(&settings).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"step_up": {"reauthentication": 300, "level": "2"}})
        );
        assert_eq!(
            serde_json::from_value::<AdminSettings>(json).unwrap(),
            settings
        );
    }
}
