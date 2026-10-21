use std::collections::BTreeMap;

use kc_model::StringMap;

use crate::error::{OAuthResult, Reason};

/// Request parameters, each present at most once (RFC 6749 section 3.1). Empty values count
/// as absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Params(BTreeMap<String, String>);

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
}
