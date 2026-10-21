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
    pub fn parse(pairs: impl IntoIterator<Item = (String, String)>) -> OAuthResult<Self> {
        pairs
            .into_iter()
            .filter(|(_, value)| !value.is_empty())
            .try_fold(BTreeMap::new(), |params, (name, value)| {
                if params.contains_key(&name) {
                    Err(Reason::RepeatedParameter(name).into())
                } else {
                    Ok(params.into_iter().chain([(name, value)]).collect())
                }
            })
            .map(Self)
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
    use super::*;
    use crate::vocabulary::param;

    fn pairs(raw: &[(&str, &str)]) -> Vec<(String, String)> {
        raw.iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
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
