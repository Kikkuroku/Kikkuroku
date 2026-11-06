use std::error::Error;
use std::fmt;

use kc_model::StringMap;
use kc_model::vocabulary::config_value;

/// The typed configuration of a flow step, read from the step's string map.
pub trait StepConfig: Sized {
    /// `config` is `None` for a step without configuration.
    fn parse(config: Option<&StringMap>) -> Result<Self, ConfigError>;
}

/// Whether `config` reads as a `C`, the way the step reads it when it runs.
pub fn check_config<C: StepConfig>(config: Option<&StringMap>) -> Result<(), ConfigError> {
    C::parse(config).map(drop)
}

/// A step configuration entry that is missing or cannot be read, or a configuration the step
/// refuses as a whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(Fault);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Fault {
    Missing(&'static str),
    Invalid(&'static str),
    Refused(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConfigErrorKind {
    Missing,
    Invalid,
    /// The configuration as a whole is not one the step takes, e.g. one a component's usage
    /// schema refuses.
    Refused,
}

impl ConfigError {
    pub const fn missing(key: &'static str) -> Self {
        Self(Fault::Missing(key))
    }

    pub const fn invalid(key: &'static str) -> Self {
        Self(Fault::Invalid(key))
    }

    /// `reason` names entries, never their values: it is shown to administrators.
    pub fn refused(reason: impl Into<String>) -> Self {
        Self(Fault::Refused(reason.into()))
    }

    pub const fn kind(&self) -> ConfigErrorKind {
        match self.0 {
            Fault::Missing(_) => ConfigErrorKind::Missing,
            Fault::Invalid(_) => ConfigErrorKind::Invalid,
            Fault::Refused(_) => ConfigErrorKind::Refused,
        }
    }

    /// The configuration key at fault; `None` when the configuration as a whole is.
    pub const fn key(&self) -> Option<&'static str> {
        match self.0 {
            Fault::Missing(key) | Fault::Invalid(key) => Some(key),
            Fault::Refused(_) => None,
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Fault::Missing(key) => write!(f, "step configuration lacks `{key}`"),
            Fault::Invalid(key) => write!(f, "step configuration has an invalid `{key}`"),
            Fault::Refused(reason) => write!(f, "step configuration is refused: {reason}"),
        }
    }
}

impl Error for ConfigError {}

/// Reads the entries of a step configuration; blank values count as unset.
#[derive(Debug, Clone, Copy)]
pub struct ConfigEntries<'a>(Option<&'a StringMap>);

impl<'a> ConfigEntries<'a> {
    pub const fn of(config: Option<&'a StringMap>) -> Self {
        Self(config)
    }

    /// The trimmed value of `key`.
    pub fn optional(self, key: &str) -> Option<&'a str> {
        self.0
            .and_then(|config| config.get(key))
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
    }

    pub fn required(self, key: &'static str) -> Result<&'a str, ConfigError> {
        self.optional(key).ok_or(ConfigError::missing(key))
    }

    /// `key` read with `parse`, when set.
    pub fn parsed<T, E>(
        self,
        key: &'static str,
        parse: impl FnOnce(&'a str) -> Result<T, E>,
    ) -> Result<Option<T>, ConfigError> {
        self.optional(key)
            .map(|value| parse(value).map_err(|_| ConfigError::invalid(key)))
            .transpose()
    }

    /// `key` read with `parse`.
    pub fn required_parsed<T, E>(
        self,
        key: &'static str,
        parse: impl FnOnce(&'a str) -> Result<T, E>,
    ) -> Result<T, ConfigError> {
        self.parsed(key, parse)?.ok_or(ConfigError::missing(key))
    }

    /// `true` or `false`; `default` when unset.
    pub fn flag(self, key: &'static str, default: bool) -> Result<bool, ConfigError> {
        self.parsed(key, |value| match value {
            config_value::TRUE => Ok(true),
            config_value::FALSE => Ok(false),
            _ => Err(()),
        })
        .map(|flag| flag.unwrap_or(default))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(entries: &[(&str, &str)]) -> StringMap {
        entries
            .iter()
            .map(|&(key, value)| (key.to_owned(), value.to_owned()))
            .collect()
    }

    #[test]
    fn refusals_concern_the_whole_configuration_and_say_why() {
        let refused = ConfigError::refused("`answer` is required");
        assert_eq!(refused.kind(), ConfigErrorKind::Refused);
        assert_eq!(refused.key(), None);
        assert!(refused.to_string().contains("`answer` is required"));
        assert_eq!(ConfigError::missing("role").key(), Some("role"));
    }

    #[test]
    fn blank_values_count_as_unset() {
        let config = config(&[("name", "  "), ("other", " value ")]);
        let entries = ConfigEntries::of(Some(&config));
        assert_eq!(entries.optional("name"), None);
        assert_eq!(entries.optional("other"), Some("value"));
        assert_eq!(
            entries.required("name").unwrap_err().kind(),
            ConfigErrorKind::Missing
        );
        assert_eq!(ConfigEntries::of(None).optional("other"), None);
    }

    #[test]
    fn flags_are_true_or_false() {
        let config = config(&[("on", "true"), ("off", "false"), ("bad", "yes")]);
        let entries = ConfigEntries::of(Some(&config));
        assert_eq!(entries.flag("on", false), Ok(true));
        assert_eq!(entries.flag("off", true), Ok(false));
        assert_eq!(entries.flag("unset", true), Ok(true));
        assert_eq!(entries.flag("bad", false), Err(ConfigError::invalid("bad")));
    }
}
