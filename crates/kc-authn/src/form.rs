use std::collections::BTreeMap;
use std::fmt;

use kc_model::REDACTED;

/// The fields of a submitted form; the last value wins for repeated names. `Debug` shows
/// the names only.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Form(BTreeMap<String, String>);

impl fmt::Debug for Form {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.0.keys().map(|name| (name, REDACTED)))
            .finish()
    }
}

impl Form {
    pub fn new(fields: impl IntoIterator<Item = (String, String)>) -> Self {
        Self(fields.into_iter().collect())
    }

    /// The trimmed value of `name`, when not empty.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .get(name)
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
    }

    /// The untrimmed value of `name` (passwords).
    pub fn raw(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }

    /// The form without the field `name`.
    #[must_use]
    pub fn without(self, name: &str) -> Self {
        Self(
            self.0
                .into_iter()
                .filter(|(field, _)| field != name)
                .collect(),
        )
    }

    /// Every field with its untrimmed value.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_drops_the_field() {
        let form = Form::new([
            ("token".to_owned(), "t".to_owned()),
            ("code".to_owned(), "1".to_owned()),
        ]);
        let kept: Vec<_> = form
            .without("token")
            .entries()
            .map(|(name, _)| name.to_owned())
            .collect();
        assert_eq!(kept, ["code"]);
    }

    #[test]
    fn debug_shows_the_field_names_only() {
        const FIELD: &str = "password";
        const VALUE: &str = "correct horse battery staple";
        let shown = format!("{:?}", Form::new([(FIELD.to_owned(), VALUE.to_owned())]));
        assert!(shown.contains(FIELD) && !shown.contains(VALUE), "{shown}");
    }
}
