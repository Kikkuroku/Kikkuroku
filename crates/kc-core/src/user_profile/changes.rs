use std::collections::BTreeMap;

/// Submitted attribute values by attribute name. Attributes left out keep their current values;
/// an empty list, or one with blank values only, clears an attribute.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttributeChanges(BTreeMap<String, Vec<String>>);

impl AttributeChanges {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the values submitted for `name`.
    #[must_use]
    pub fn with(
        self,
        name: impl Into<String>,
        values: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self(
            self.0
                .into_iter()
                .chain([(name.into(), values.into_iter().map(Into::into).collect())])
                .collect(),
        )
    }

    pub fn get(&self, name: &str) -> Option<&[String]> {
        self.0.get(name).map(Vec::as_slice)
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }
}

impl FromIterator<(String, Vec<String>)> for AttributeChanges {
    fn from_iter<I: IntoIterator<Item = (String, Vec<String>)>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}
