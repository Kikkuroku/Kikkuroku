use std::collections::BTreeMap;
use std::fmt;

use kc_model::{REDACTED, StringMap};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{OAuthResult, Reason};
use crate::vocabulary::param;

/// Parameters whose values `Debug` shows.
const SHOWN: [&str; 26] = [
    param::GRANT_TYPE,
    param::SCOPE,
    param::CLIENT_ID,
    param::CLIENT_ASSERTION_TYPE,
    param::REDIRECT_URI,
    param::TOKEN_TYPE_HINT,
    param::RESPONSE_TYPE,
    param::RESPONSE_MODE,
    param::CODE_CHALLENGE_METHOD,
    param::PROMPT,
    param::MAX_AGE,
    param::ACR_VALUES,
    param::UI_LOCALES,
    param::ERROR,
    param::ERROR_DESCRIPTION,
    param::ISSUER,
    param::POST_LOGOUT_REDIRECT_URI,
    param::SUBJECT_TOKEN_TYPE,
    param::REQUESTED_TOKEN_TYPE,
    param::AUDIENCE,
    param::RESOURCE,
    param::IDP_HINT,
    param::ACTION,
    param::LOCALE,
    param::BINDING_MESSAGE,
    param::REQUESTED_EXPIRY,
];

/// Parameters a request may repeat (RFC 8693 section 2.1, RFC 8707 section 2).
const REPEATABLE: [&str; 3] = [param::AUDIENCE, param::RESOURCE, param::PERMISSION];

/// Request parameters, each present at most once (RFC 6749 section 3.1) except the
/// `REPEATABLE` ones. Empty values count as absent. `Debug` redacts the values of parameters
/// outside `SHOWN`. Serialized as an object of strings, with an array for a parameter of
/// several values.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Params {
    first: BTreeMap<String, String>,
    /// The values of repeatable parameters after their first.
    later: BTreeMap<String, Vec<String>>,
}

/// The serialized values of one parameter.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Values<T> {
    One(T),
    Several(Vec<T>),
}

impl Serialize for Params {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.first.keys().map(|name| {
            let values = match self.values(name).as_slice() {
                [one] => Values::One(*one),
                several => Values::Several(several.to_vec()),
            };
            (name, values)
        }))
    }
}

impl<'de> Deserialize<'de> for Params {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let stored = BTreeMap::<String, Values<String>>::deserialize(deserializer)?;
        Self::parse(stored.into_iter().flat_map(|(name, values)| {
            let values = match values {
                Values::One(value) => vec![value],
                Values::Several(values) => values,
            };
            values.into_iter().map(move |value| (name.clone(), value))
        }))
        .map_err(D::Error::custom)
    }
}

impl fmt::Debug for Params {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.first.iter().map(|(name, value)| {
                let shown = if SHOWN.contains(&name.as_str()) {
                    value.as_str()
                } else {
                    REDACTED
                };
                (name, shown)
            }))
            .finish()
    }
}

impl From<StringMap> for Params {
    fn from(map: StringMap) -> Self {
        Self {
            first: map
                .into_iter()
                .filter(|(_, value)| !value.is_empty())
                .collect(),
            later: BTreeMap::new(),
        }
    }
}

impl Params {
    /// The error names the parameter whose second occurrence comes first.
    pub fn parse(pairs: impl IntoIterator<Item = (String, String)>) -> OAuthResult<Self> {
        let present: Vec<(String, String)> = pairs
            .into_iter()
            .filter(|(_, value)| !value.is_empty())
            .collect();
        let first_seen: BTreeMap<&str, usize> = present
            .iter()
            .enumerate()
            .rev()
            .map(|(index, (name, _))| (name.as_str(), index))
            .collect();
        let is_first = |index: usize, name: &str| first_seen.get(name) == Some(&index);
        let repeated = present
            .iter()
            .enumerate()
            .find(|(index, (name, _))| {
                !is_first(*index, name) && !REPEATABLE.contains(&name.as_str())
            })
            .map(|(_, (name, _))| name.clone());
        if let Some(name) = repeated {
            return Err(Reason::RepeatedParameter(name).into());
        }
        let later = REPEATABLE
            .iter()
            .filter_map(|repeatable| {
                let values: Vec<String> = present
                    .iter()
                    .enumerate()
                    .filter(|(index, (name, _))| name == repeatable && !is_first(*index, name))
                    .map(|(_, (_, value))| value.clone())
                    .collect();
                (!values.is_empty()).then(|| ((*repeatable).to_owned(), values))
            })
            .collect();
        let first = present
            .iter()
            .enumerate()
            .filter(|(index, (name, _))| is_first(*index, name))
            .map(|(_, pair)| pair.clone())
            .collect();
        Ok(Self { first, later })
    }

    /// Whether a request may repeat `name`.
    pub fn is_repeatable(name: &str) -> bool {
        REPEATABLE.contains(&name)
    }

    /// `self` with `value` as the only value of `name`.
    #[must_use]
    pub fn with(self, name: &str, value: impl Into<String>) -> Self {
        Self {
            first: self
                .first
                .into_iter()
                .chain([(name.to_owned(), value.into())])
                .collect(),
            later: self
                .later
                .into_iter()
                .filter(|(repeated, _)| repeated != name)
                .collect(),
        }
    }

    /// `self` without any value of `name`.
    #[must_use]
    pub fn without(self, name: &str) -> Self {
        Self {
            first: self
                .first
                .into_iter()
                .filter(|(present, _)| present != name)
                .collect(),
            later: self
                .later
                .into_iter()
                .filter(|(present, _)| present != name)
                .collect(),
        }
    }

    /// The bytes of every name and value together.
    pub fn bytes(&self) -> usize {
        let first = self.first.iter().map(|(name, value)| (name, value.len()));
        let later = self
            .later
            .iter()
            .flat_map(|(name, values)| values.iter().map(move |value| (name, value.len())));
        first.chain(later).fold(0, |total: usize, (name, value)| {
            total.saturating_add(name.len()).saturating_add(value)
        })
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.first.get(name).map(String::as_str)
    }

    /// Every value of `name` in the order sent; only `REPEATABLE` parameters have several.
    pub fn values(&self, name: &str) -> Vec<&str> {
        self.get(name)
            .into_iter()
            .chain(
                self.later
                    .get(name)
                    .into_iter()
                    .flatten()
                    .map(String::as_str),
            )
            .collect()
    }

    /// The parameters with the first value of repeatable ones.
    pub fn to_map(&self) -> StringMap {
        self.first.clone()
    }

    pub fn require(&self, name: &'static str) -> OAuthResult<&str> {
        self.get(name)
            .ok_or_else(|| Reason::MissingParameter(name).into())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::vocabulary::param;

    fn pairs(raw: &[(&str, &str)]) -> Vec<(String, String)> {
        raw.iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn many_parameters_parse_quickly() {
        const COUNT: usize = 100_000;
        const BOUND: Duration = Duration::from_secs(5);
        let names: Vec<String> = (0..COUNT).map(|i| format!("p{i}")).collect();
        let distinct: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "1")).collect();
        let start = Instant::now();
        assert!(Params::parse(pairs(&distinct)).is_ok());
        let repeated = [distinct.as_slice(), &[(names[0].as_str(), "2")]].concat();
        assert_eq!(
            Params::parse(pairs(&repeated)).unwrap_err().reason(),
            &Reason::RepeatedParameter(names[0].clone())
        );
        assert!(start.elapsed() < BOUND, "took {:?}", start.elapsed());
    }

    #[test]
    fn the_earliest_repetition_is_reported() {
        let err = Params::parse(pairs(&[
            (param::SCOPE, "a"),
            (param::CODE, "b"),
            (param::CODE, "c"),
            (param::SCOPE, "d"),
        ]))
        .unwrap_err();
        assert_eq!(
            err.reason(),
            &Reason::RepeatedParameter(param::CODE.to_owned())
        );
    }

    #[test]
    fn repeated_parameters_are_rejected() {
        assert!(Params::parse(pairs(&[(param::SCOPE, "a"), (param::SCOPE, "b")])).is_err());
        let params = Params::parse(pairs(&[(param::SCOPE, "a"), (param::CODE, "")])).unwrap();
        assert_eq!(params.get(param::SCOPE), Some("a"));
        assert_eq!(params.get(param::CODE), None);
        assert!(params.require(param::CODE).is_err());
    }

    #[test]
    fn debug_shows_only_values_that_carry_no_secret() {
        const CLIENT: &str = "spa";
        const SECRET: &str = "client-secret-value";
        const CODE: &str = "authorization-code-value";
        let params = Params::parse(
            [
                (param::CLIENT_ID, CLIENT),
                (param::CLIENT_SECRET, SECRET),
                (param::CODE, CODE),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned())),
        )
        .unwrap();
        let shown = format!("{params:?}");
        assert!(shown.contains(CLIENT), "{shown}");
        assert!(!shown.contains(SECRET) && !shown.contains(CODE), "{shown}");
    }

    #[test]
    fn audiences_may_repeat_and_keep_their_order() {
        const FIRST: &str = "orders";
        const SECOND: &str = "billing";
        let params = Params::parse(pairs(&[
            (param::AUDIENCE, FIRST),
            (param::SCOPE, FIRST),
            (param::AUDIENCE, SECOND),
        ]))
        .unwrap();
        assert_eq!(params.values(param::AUDIENCE), [FIRST, SECOND]);
        assert_eq!(params.get(param::AUDIENCE), Some(FIRST));
        assert_eq!(params.values(param::SCOPE), [FIRST]);
    }

    #[test]
    fn serialized_parameters_keep_every_value() {
        const CLIENT: &str = "spa";
        const ORDERS: &str = "https://orders.example";
        const BILLING: &str = "https://billing.example";
        let params = Params::parse(pairs(&[
            (param::RESOURCE, ORDERS),
            (param::CLIENT_ID, CLIENT),
            (param::RESOURCE, BILLING),
        ]))
        .unwrap();
        let json = serde_json::to_value(&params).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"client_id": CLIENT, "resource": [ORDERS, BILLING]})
        );
        assert_eq!(serde_json::from_value::<Params>(json).unwrap(), params);
        let repeated = serde_json::json!({"client_id": [CLIENT, CLIENT]});
        assert!(serde_json::from_value::<Params>(repeated).is_err());
    }

    #[test]
    fn with_replaces_every_value() {
        const REPLACED: &str = "https://orders.example";
        const REPLACEMENT: &str = "https://billing.example";
        let params = Params::parse(pairs(&[
            (param::RESOURCE, REPLACED),
            (param::RESOURCE, REPLACED),
        ]))
        .unwrap()
        .with(param::RESOURCE, REPLACEMENT);
        assert_eq!(params.values(param::RESOURCE), [REPLACEMENT]);
        assert_eq!(params.get(param::RESOURCE), Some(REPLACEMENT));
    }

    #[test]
    fn without_removes_every_value_and_nothing_else() {
        const ORDERS: &str = "https://orders.example";
        const CLIENT: &str = "spa";
        let params = Params::parse(pairs(&[
            (param::RESOURCE, ORDERS),
            (param::CLIENT_ID, CLIENT),
            (param::RESOURCE, ORDERS),
        ]))
        .unwrap();
        let removed = params.clone().without(param::RESOURCE);
        assert_eq!(removed.values(param::RESOURCE), Vec::<&str>::new());
        assert_eq!(removed.get(param::CLIENT_ID), Some(CLIENT));
        assert_eq!(params.clone().without(param::SCOPE), params);
    }
}
