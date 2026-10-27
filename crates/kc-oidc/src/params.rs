use std::collections::BTreeMap;
use std::fmt;

use kc_model::{REDACTED, StringMap};

use crate::error::{OAuthResult, Reason};
use crate::vocabulary::param;

/// Parameters whose values `Debug` shows.
const SHOWN: [&str; 25] = [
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
    param::IDP_HINT,
    param::ACTION,
    param::LOCALE,
    param::BINDING_MESSAGE,
    param::REQUESTED_EXPIRY,
];

/// Parameters a request may repeat (RFC 8693 section 2.1).
const REPEATABLE: [&str; 1] = [param::AUDIENCE];

/// Request parameters, each present at most once (RFC 6749 section 3.1) except the
/// [`REPEATABLE`] ones. Empty values count as absent. `Debug` redacts the values of parameters
/// outside [`SHOWN`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Params {
    first: BTreeMap<String, String>,
    /// The values of repeatable parameters after their first.
    later: BTreeMap<String, Vec<String>>,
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

    pub fn get(&self, name: &str) -> Option<&str> {
        self.first.get(name).map(String::as_str)
    }

    /// Every value of `name` in the order sent; only [`REPEATABLE`] parameters have several.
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

    /// The parameters as stored with a pushed authorization request; repeatable ones keep
    /// their first value.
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
}
