use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::ValidationError;
use crate::names::Alias;
use crate::vocabulary::{action_status, separator};

/// A required action a client asks for (an application-initiated action): `kc_action=alias`,
/// or `kc_action=alias:parameter` for actions that take one (e.g. the identity provider to
/// link).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RequestedAction {
    pub alias: Alias,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter: Option<String>,
}

impl RequestedAction {
    pub const fn new(alias: Alias) -> Self {
        Self {
            alias,
            parameter: None,
        }
    }

    #[must_use]
    pub fn with_parameter(self, parameter: impl Into<String>) -> Self {
        Self {
            parameter: Some(parameter.into()),
            ..self
        }
    }
}

/// As the client asks for it.
impl fmt::Display for RequestedAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.parameter {
            Some(parameter) => write!(
                f,
                "{}{}{parameter}",
                self.alias,
                separator::ACTION_PARAMETER
            ),
            None => write!(f, "{}", self.alias),
        }
    }
}

impl FromStr for RequestedAction {
    type Err = ValidationError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let (alias, parameter) = match raw.split_once(separator::ACTION_PARAMETER) {
            Some((alias, parameter)) => (alias, Some(parameter.to_owned())),
            None => (raw, None),
        };
        Ok(Self {
            alias: Alias::parse(alias)?,
            parameter: parameter.filter(|parameter| !parameter.is_empty()),
        })
    }
}

/// How an application-initiated action ended, as the client is told (`kc_action_status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    Success,
    /// The user declined it.
    Cancelled,
    /// It cannot run: unknown, disabled, not for applications to ask for, or not applicable.
    Error,
}

impl ActionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => action_status::SUCCESS,
            Self::Cancelled => action_status::CANCELLED,
            Self::Error => action_status::ERROR,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential::CredentialKind;
    use crate::vocabulary::required_action::{DELETE_CREDENTIAL, UPDATE_PASSWORD};

    #[test]
    fn requested_actions_read_as_they_are_written() {
        let alias = Alias::parse(DELETE_CREDENTIAL).unwrap();
        let parameter = CredentialKind::Otp.as_str();
        let with_parameter = RequestedAction::new(alias.clone()).with_parameter(parameter);
        let without = RequestedAction::new(Alias::parse(UPDATE_PASSWORD).unwrap());
        for action in [with_parameter, without] {
            assert_eq!(
                action.to_string().parse::<RequestedAction>().unwrap(),
                action
            );
        }
        assert_eq!(
            RequestedAction::new(alias)
                .with_parameter(parameter)
                .to_string(),
            [DELETE_CREDENTIAL, parameter].join(&separator::ACTION_PARAMETER.to_string())
        );
    }
}
