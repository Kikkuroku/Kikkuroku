use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::assurance::AuthenticationLevel;
use crate::names::AcrValue;

/// Maps `acr` values to the levels of authentication they stand for.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AcrLevels(BTreeMap<AcrValue, AuthenticationLevel>);

impl AcrLevels {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The mapped values, sorted.
    pub fn values(&self) -> impl Iterator<Item = &AcrValue> {
        self.0.keys()
    }

    /// The level `acr` stands for: its mapping, else the level it names as a number.
    pub fn level_of(&self, acr: &AcrValue) -> Option<AuthenticationLevel> {
        self.0
            .get(acr)
            .copied()
            .or_else(|| acr.as_str().parse().ok())
    }

    /// The `acr` value to report for an authentication at `level`: of the `requested` values,
    /// then the mapped ones, the first standing for the highest level not above `level`. The
    /// level as a number when nothing is mapped or no value fits.
    pub fn acr_of(&self, level: AuthenticationLevel, requested: &[AcrValue]) -> AcrValue {
        let candidates = requested.iter().chain(self.0.keys());
        let best = candidates
            .filter_map(|acr| {
                self.level_of(acr)
                    .filter(|mapped| *mapped <= level)
                    .map(|mapped| (mapped, acr))
            })
            .fold(
                None,
                |best: Option<(AuthenticationLevel, &AcrValue)>, next| match best {
                    Some((highest, _)) if highest >= next.0 => best,
                    _ => Some(next),
                },
            );
        best.filter(|_| !self.is_empty())
            .map_or_else(|| AcrValue::from(level), |(_, acr)| acr.clone())
    }

    /// The `acr` value to ask for an authentication at `level` or above: the mapped one
    /// standing for the lowest such level, else the level as a number.
    pub fn reaching(&self, level: AuthenticationLevel) -> AcrValue {
        self.0
            .iter()
            .filter(|&(_, mapped)| *mapped >= level)
            .min_by_key(|&(_, mapped)| *mapped)
            .map_or_else(|| AcrValue::from(level), |(acr, _)| acr.clone())
    }
}

impl FromIterator<(AcrValue, AuthenticationLevel)> for AcrLevels {
    fn from_iter<I: IntoIterator<Item = (AcrValue, AuthenticationLevel)>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

/// The `acr` values a client asks for (OpenID Connect Core 3.1.2.1 and 5.5.1.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestedAcr {
    #[default]
    Unspecified,
    /// From `acr_values` or a voluntary `acr` claim: the login aims for one of them.
    Voluntary(Vec<AcrValue>),
    /// From an essential `acr` claim: the login fails unless it reaches one of them.
    Essential(Vec<AcrValue>),
}

impl RequestedAcr {
    /// `Unspecified` when `values` is empty.
    pub fn voluntary(values: Vec<AcrValue>) -> Self {
        if values.is_empty() {
            Self::Unspecified
        } else {
            Self::Voluntary(values)
        }
    }

    /// `Unspecified` when `values` is empty.
    pub fn essential(values: Vec<AcrValue>) -> Self {
        if values.is_empty() {
            Self::Unspecified
        } else {
            Self::Essential(values)
        }
    }

    pub fn values(&self) -> &[AcrValue] {
        match self {
            Self::Unspecified => &[],
            Self::Voluntary(values) | Self::Essential(values) => values,
        }
    }

    /// `defaults`, asked for voluntarily, when nothing was asked for.
    #[must_use]
    pub fn or_defaults(self, defaults: &[AcrValue]) -> Self {
        match self {
            Self::Unspecified => Self::voluntary(defaults.to_vec()),
            requested => requested,
        }
    }

    /// The level the login has to reach: the lowest one the values stand for. A voluntary
    /// value no level maps to stands for single sign-on; an essential one is the `Err`.
    pub fn level(&self, mapping: &AcrLevels) -> Result<Option<RequestedLevel>, AcrValue> {
        match self {
            Self::Unspecified => Ok(None),
            Self::Voluntary(values) => Ok(values
                .iter()
                .map(|acr| {
                    mapping
                        .level_of(acr)
                        .unwrap_or(AuthenticationLevel::SINGLE_SIGN_ON)
                })
                .min()
                .map(RequestedLevel::Voluntary)),
            Self::Essential(values) => values
                .iter()
                .map(|acr| mapping.level_of(acr).ok_or_else(|| acr.clone()))
                .collect::<Result<Vec<_>, _>>()
                .map(|levels| levels.into_iter().min().map(RequestedLevel::Essential)),
        }
    }
}

/// The level of authentication a login has to reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestedLevel {
    /// Reached when the flow allows it; the login succeeds below it.
    Voluntary(AuthenticationLevel),
    /// The login fails below it.
    Essential(AuthenticationLevel),
}

impl RequestedLevel {
    pub const fn level(self) -> AuthenticationLevel {
        match self {
            Self::Voluntary(level) | Self::Essential(level) => level,
        }
    }

    pub const fn is_essential(self) -> bool {
        matches!(self, Self::Essential(_))
    }

    /// An authentication at `achieved` does not meet an essential request.
    pub fn unmet_by(self, achieved: AuthenticationLevel) -> bool {
        self.is_essential() && achieved < self.level()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acr(raw: &str) -> AcrValue {
        AcrValue::parse(raw).unwrap()
    }

    fn level(n: u32) -> AuthenticationLevel {
        AuthenticationLevel::new(n)
    }

    fn mapping() -> AcrLevels {
        [(acr("silver"), level(1)), (acr("gold"), level(2))]
            .into_iter()
            .collect()
    }

    #[test]
    fn values_map_to_levels_or_name_them() {
        let mapping = mapping();
        assert_eq!(mapping.level_of(&acr("gold")), Some(level(2)));
        assert_eq!(mapping.level_of(&acr("3")), Some(level(3)));
        assert_eq!(mapping.level_of(&acr("bronze")), None);
    }

    #[test]
    fn levels_are_asked_for_by_the_lowest_value_reaching_them() {
        let mapping = mapping();
        assert_eq!(mapping.reaching(level(1)), acr("silver"));
        assert_eq!(mapping.reaching(level(2)), acr("gold"));
        assert_eq!(mapping.reaching(level(3)), AcrValue::from(level(3)));
        assert_eq!(
            AcrLevels::default().reaching(level(2)),
            AcrValue::from(level(2))
        );
    }

    #[test]
    fn the_lowest_requested_level_counts() {
        let mapping = mapping();
        let voluntary = RequestedAcr::voluntary(vec![acr("gold"), acr("silver")]);
        assert_eq!(
            voluntary.level(&mapping),
            Ok(Some(RequestedLevel::Voluntary(level(1))))
        );
        let unknown = RequestedAcr::voluntary(vec![acr("gold"), acr("bronze")]);
        assert_eq!(
            unknown.level(&mapping),
            Ok(Some(RequestedLevel::Voluntary(
                AuthenticationLevel::SINGLE_SIGN_ON
            )))
        );
        let essential = RequestedAcr::essential(vec![acr("gold")]);
        assert_eq!(
            essential.level(&mapping),
            Ok(Some(RequestedLevel::Essential(level(2))))
        );
        assert_eq!(
            RequestedAcr::essential(vec![acr("bronze")]).level(&mapping),
            Err(acr("bronze"))
        );
        assert_eq!(RequestedAcr::Unspecified.level(&mapping), Ok(None));
    }

    #[test]
    fn defaults_apply_only_when_nothing_is_requested() {
        let defaults = [acr("silver")];
        assert_eq!(
            RequestedAcr::Unspecified.or_defaults(&defaults),
            RequestedAcr::Voluntary(defaults.to_vec())
        );
        let essential = RequestedAcr::essential(vec![acr("gold")]);
        assert_eq!(essential.clone().or_defaults(&defaults), essential);
        assert_eq!(
            RequestedAcr::Unspecified.or_defaults(&[]),
            RequestedAcr::Unspecified
        );
    }

    #[test]
    fn reported_acr_prefers_requested_values_below_the_level() {
        let mapping = mapping();
        assert_eq!(mapping.acr_of(level(2), &[]), acr("gold"));
        assert_eq!(mapping.acr_of(level(1), &[acr("gold")]), acr("silver"));
        assert_eq!(mapping.acr_of(level(3), &[acr("2")]), acr("2"));
        assert_eq!(mapping.acr_of(level(0), &[]), acr("0"));
        assert_eq!(AcrLevels::default().acr_of(level(1), &[acr("1")]), acr("1"));
        assert_eq!(AcrLevels::default().acr_of(level(2), &[acr("1")]), acr("2"));
    }

    #[test]
    fn only_essential_requests_go_unmet() {
        assert!(RequestedLevel::Essential(level(2)).unmet_by(level(1)));
        assert!(!RequestedLevel::Essential(level(2)).unmet_by(level(2)));
        assert!(!RequestedLevel::Voluntary(level(2)).unmet_by(level(1)));
    }
}
