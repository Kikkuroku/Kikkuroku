use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use chrono::TimeDelta;
use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::vocabulary::amr;

/// A level of authentication (LoA): higher levels stand for stronger authentication.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AuthenticationLevel(u32);

impl AuthenticationLevel {
    /// Signed in with a single sign-on session, without authenticating.
    pub const SINGLE_SIGN_ON: Self = Self(0);
    /// Authenticated through a flow that guards no levels.
    pub const AUTHENTICATED: Self = Self(1);

    pub const fn new(level: u32) -> Self {
        Self(level)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

impl FromStr for AuthenticationLevel {
    type Err = std::num::ParseIntError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse().map(Self)
    }
}

impl fmt::Display for AuthenticationLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// When each level of authentication was last reached.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AuthenticationLevels(BTreeMap<AuthenticationLevel, Timestamp>);

impl AuthenticationLevels {
    #[must_use]
    pub fn with(self, level: AuthenticationLevel, at: Timestamp) -> Self {
        Self(self.0.into_iter().chain([(level, at)]).collect())
    }

    /// Both, each level at the later of its times.
    #[must_use]
    pub fn merged(self, other: Self) -> Self {
        other
            .0
            .into_iter()
            .fold(self, |merged, (level, at)| match merged.reached_at(level) {
                Some(earlier) if earlier >= at => merged,
                _ => merged.with(level, at),
            })
    }

    pub fn reached_at(&self, level: AuthenticationLevel) -> Option<Timestamp> {
        self.0.get(&level).copied()
    }

    pub fn contains(&self, level: AuthenticationLevel) -> bool {
        self.0.contains_key(&level)
    }

    /// `level` was reached no longer than `max_age` before `now`.
    pub fn holds(&self, level: AuthenticationLevel, max_age: Duration, now: Timestamp) -> bool {
        self.reached_at(level).is_some_and(|at| {
            TimeDelta::from_std(max_age)
                .is_ok_and(|max_age| now.signed_duration_since(at) <= max_age)
        })
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (AuthenticationLevel, Timestamp)> + '_ {
        self.0.iter().map(|(level, at)| (*level, *at))
    }
}

impl FromIterator<(AuthenticationLevel, Timestamp)> for AuthenticationLevels {
    fn from_iter<I: IntoIterator<Item = (AuthenticationLevel, Timestamp)>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

/// An authentication method reference (RFC 8176), as listed in the `amr` claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(into = "&'static str", try_from = "String")]
pub enum AuthenticationMethod {
    Face,
    Fingerprint,
    Geolocation,
    HardwareKey,
    Iris,
    KnowledgeBased,
    MultipleChannels,
    MultipleFactors,
    OneTimePassword,
    Pin,
    Password,
    RiskBased,
    Retina,
    SmartCard,
    Sms,
    SoftwareKey,
    Telephone,
    UserPresence,
    Voice,
    WindowsIntegrated,
}

impl AuthenticationMethod {
    pub const ALL: [Self; 20] = [
        Self::Face,
        Self::Fingerprint,
        Self::Geolocation,
        Self::HardwareKey,
        Self::Iris,
        Self::KnowledgeBased,
        Self::MultipleChannels,
        Self::MultipleFactors,
        Self::OneTimePassword,
        Self::Pin,
        Self::Password,
        Self::RiskBased,
        Self::Retina,
        Self::SmartCard,
        Self::Sms,
        Self::SoftwareKey,
        Self::Telephone,
        Self::UserPresence,
        Self::Voice,
        Self::WindowsIntegrated,
    ];

    /// The registered `amr` value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Face => amr::FACE,
            Self::Fingerprint => amr::FINGERPRINT,
            Self::Geolocation => amr::GEOLOCATION,
            Self::HardwareKey => amr::HARDWARE_KEY,
            Self::Iris => amr::IRIS,
            Self::KnowledgeBased => amr::KNOWLEDGE_BASED,
            Self::MultipleChannels => amr::MULTIPLE_CHANNELS,
            Self::MultipleFactors => amr::MULTIPLE_FACTORS,
            Self::OneTimePassword => amr::ONE_TIME_PASSWORD,
            Self::Pin => amr::PIN,
            Self::Password => amr::PASSWORD,
            Self::RiskBased => amr::RISK_BASED,
            Self::Retina => amr::RETINA,
            Self::SmartCard => amr::SMART_CARD,
            Self::Sms => amr::SMS,
            Self::SoftwareKey => amr::SOFTWARE_KEY,
            Self::Telephone => amr::TELEPHONE,
            Self::UserPresence => amr::USER_PRESENCE,
            Self::Voice => amr::VOICE,
            Self::WindowsIntegrated => amr::WINDOWS_INTEGRATED,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|method| method.as_str() == raw)
    }
}

impl From<AuthenticationMethod> for &'static str {
    fn from(method: AuthenticationMethod) -> Self {
        method.as_str()
    }
}

impl TryFrom<String> for AuthenticationMethod {
    type Error = UnknownMethod;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value).ok_or(UnknownMethod(value))
    }
}

impl fmt::Display for AuthenticationMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A value that is not a registered authentication method reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownMethod(String);

impl fmt::Display for UnknownMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown authentication method `{}`", self.0)
    }
}

impl std::error::Error for UnknownMethod {}

/// What a login or a user session proved about the user: the levels of authentication
/// reached and the methods used.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assurance {
    pub levels: AuthenticationLevels,
    pub methods: BTreeSet<AuthenticationMethod>,
}

impl Assurance {
    /// Nothing proved: no level reached, no method used.
    pub fn is_empty(&self) -> bool {
        self.levels.is_empty() && self.methods.is_empty()
    }

    #[must_use]
    pub fn with_level(self, level: AuthenticationLevel, at: Timestamp) -> Self {
        Self {
            levels: self.levels.with(level, at),
            ..self
        }
    }

    #[must_use]
    pub fn with_method(self, method: AuthenticationMethod) -> Self {
        Self {
            methods: self.methods.into_iter().chain([method]).collect(),
            ..self
        }
    }

    /// What both proved.
    #[must_use]
    pub fn merged(self, other: Self) -> Self {
        Self {
            levels: self.levels.merged(other.levels),
            methods: self.methods.into_iter().chain(other.methods).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};

    use super::*;

    fn t(minutes: i64) -> Timestamp {
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap() + TimeDelta::minutes(minutes)
    }

    const ONE: AuthenticationLevel = AuthenticationLevel::new(1);
    const TWO: AuthenticationLevel = AuthenticationLevel::new(2);

    #[test]
    fn merging_keeps_the_later_time_of_each_level() {
        let earlier = AuthenticationLevels::default()
            .with(ONE, t(0))
            .with(TWO, t(10));
        let later = AuthenticationLevels::default()
            .with(ONE, t(5))
            .with(TWO, t(1));
        let merged = earlier.merged(later);
        assert_eq!(merged.reached_at(ONE), Some(t(5)));
        assert_eq!(merged.reached_at(TWO), Some(t(10)));
    }

    #[test]
    fn levels_hold_for_their_max_age() {
        let levels = AuthenticationLevels::default().with(ONE, t(0));
        assert!(levels.holds(ONE, Duration::from_secs(600), t(10)));
        assert!(!levels.holds(ONE, Duration::from_secs(600), t(11)));
        assert!(!levels.holds(TWO, Duration::from_secs(600), t(0)));
    }

    #[test]
    fn levels_serialize_as_an_object_keyed_by_level() {
        let levels = AuthenticationLevels::default().with(TWO, t(0));
        let json = serde_json::to_value(&levels).unwrap();
        assert!(json.get("2").is_some());
        assert_eq!(
            serde_json::from_value::<AuthenticationLevels>(json).unwrap(),
            levels
        );
    }

    #[test]
    fn methods_use_registered_values() {
        for method in AuthenticationMethod::ALL {
            assert_eq!(serde_json::to_value(method).unwrap(), method.as_str());
            assert_eq!(AuthenticationMethod::parse(method.as_str()), Some(method));
        }
        assert_eq!(AuthenticationMethod::Password.as_str(), "pwd");
        assert!(serde_json::from_str::<AuthenticationMethod>("\"magic\"").is_err());
    }

    #[test]
    fn assurances_merge_levels_and_methods() {
        let first = Assurance::default()
            .with_level(ONE, t(0))
            .with_method(AuthenticationMethod::Password);
        let second = Assurance::default()
            .with_level(TWO, t(5))
            .with_method(AuthenticationMethod::OneTimePassword);
        let merged = first.merged(second);
        assert_eq!(merged.methods.len(), 2);
        assert!(merged.levels.contains(ONE) && merged.levels.contains(TWO));
        assert!(Assurance::default().is_empty());
    }
}
