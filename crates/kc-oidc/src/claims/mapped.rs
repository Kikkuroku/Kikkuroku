use std::collections::BTreeSet;

use kc_model::ClaimPath;
use kc_model::vocabulary::claim;
use serde_json::Value;

use super::value::{Claims, with_claim};

/// The claims and audiences mappers contributed to a token so far.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MappedToken {
    claims: Claims,
    audiences: BTreeSet<String>,
}

impl MappedToken {
    #[must_use]
    pub fn from_parts(claims: Claims, audiences: BTreeSet<String>) -> Self {
        Self { claims, audiences }
    }

    #[must_use]
    pub fn with_claim(self, path: &ClaimPath, value: Value, multivalued: bool) -> Self {
        Self {
            claims: with_claim(self.claims, path, value, multivalued),
            ..self
        }
    }

    /// Sets the top-level claim `name`.
    #[must_use]
    pub fn with_value(self, name: &str, value: Value) -> Self {
        Self {
            claims: self
                .claims
                .into_iter()
                .filter(|(existing, _)| existing != name)
                .chain([(name.to_owned(), value)])
                .collect(),
            ..self
        }
    }

    #[must_use]
    pub fn with_audience(self, audience: impl Into<String>) -> Self {
        Self {
            audiences: self
                .audiences
                .into_iter()
                .chain([audience.into()])
                .collect(),
            ..self
        }
    }

    /// The top-level claims that differ from those of `before`, with `aud` for new audiences.
    pub(crate) fn written_since(&self, before: &Self) -> BTreeSet<String> {
        self.claims
            .iter()
            .filter(|(name, value)| before.claims.get(*name) != Some(*value))
            .map(|(name, _)| name.clone())
            .chain((self.audiences != before.audiences).then(|| claim::AUDIENCE.to_owned()))
            .collect()
    }

    pub fn claims(&self) -> &Claims {
        &self.claims
    }

    pub fn audiences(&self) -> &BTreeSet<String> {
        &self.audiences
    }

    pub fn into_parts(self) -> (Claims, BTreeSet<String>) {
        (self.claims, self.audiences)
    }
}
