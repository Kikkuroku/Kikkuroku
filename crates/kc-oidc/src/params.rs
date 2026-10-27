use std::collections::BTreeMap;
use std::fmt;

use kc_model::{REDACTED, StringMap};

use crate::error::{OAuthResult, Reason};
use crate::vocabulary::param;

/// Parameters whose values `Debug` shows.
const SHOWN: [&str; 23] = [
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
];

/// Request parameters, each present at most once (RFC 6749 section 3.1). Empty values count
/// as absent. `Debug` redacts the values of parameters outside [`SHOWN`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Params(BTreeMap<String, String>);

impl fmt::Debug for Params {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.0.iter().map(|(name, value)| {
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
        Self(
            map.into_iter()
                .filter(|(_, value)| !value.is_empty())
                .collect(),
        )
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
        let repeated = present
            .iter()
            .enumerate()
            .find(|(index, (name, _))| first_seen.get(name.as_str()) != Some(index))
            .map(|(_, (name, _))| name.clone());
        match repeated {
            Some(name) => Err(Reason::RepeatedParameter(name).into()),
            None => Ok(Self(present.into_iter().collect())),
        }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    /// The parameters as stored with a pushed authorization request.
    pub fn to_map(&self) -> StringMap {
        self.0.clone()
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
}
