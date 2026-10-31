use kc_model::authz::ClaimMatch;
use serde_json::Value;

use super::Policy;
use crate::decision::Decision;
use crate::identity::Identity;

/// Permits whoever has the claim with a value the whole pattern matches: a string, number or
/// boolean as its text, an array when one of its elements matches.
#[derive(Debug)]
pub(super) struct ClaimRule(ClaimMatch);

impl ClaimRule {
    pub(super) const fn new(claim: ClaimMatch) -> Self {
        Self(claim)
    }

    fn matches(&self, value: &Value) -> bool {
        match value {
            Value::String(text) => self.0.pattern.regex().is_match(text),
            Value::Number(number) => self.0.pattern.regex().is_match(&number.to_string()),
            Value::Bool(flag) => self.0.pattern.regex().is_match(&flag.to_string()),
            Value::Array(values) => values
                .iter()
                .any(|value| !value.is_array() && self.matches(value)),
            Value::Null | Value::Object(_) => false,
        }
    }
}

impl Policy for ClaimRule {
    fn decide(&self, identity: &Identity) -> Decision {
        Decision::of(
            identity
                .claim(&self.0.claim)
                .is_some_and(|value| self.matches(value)),
        )
    }
}
