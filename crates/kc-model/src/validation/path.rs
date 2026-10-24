use std::fmt;

use crate::vocabulary::separator::{FIELD, INDEX_CLOSE, INDEX_OPEN};

/// Where a value is in the input: members and indexes from the root, shown as
/// `clients[1].roles`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FieldPath(Vec<Segment>);

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Segment {
    Member(String),
    Index(usize),
}

impl FieldPath {
    /// The input as a whole.
    pub const fn root() -> Self {
        Self(Vec::new())
    }

    /// The member `name` of the root.
    pub fn member(name: impl Into<String>) -> Self {
        Self::root().at(name)
    }

    /// The member `name` of this value.
    #[must_use]
    pub fn at(&self, name: impl Into<String>) -> Self {
        self.with(Segment::Member(name.into()))
    }

    /// The element `index` of this list.
    #[must_use]
    pub fn index(&self, index: usize) -> Self {
        self.with(Segment::Index(index))
    }

    /// This path below `parent`.
    #[must_use]
    pub fn within(self, parent: &Self) -> Self {
        Self(parent.0.iter().cloned().chain(self.0).collect())
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    fn with(&self, segment: Segment) -> Self {
        Self(self.0.iter().cloned().chain([segment]).collect())
    }
}

impl From<&Self> for FieldPath {
    fn from(path: &Self) -> Self {
        path.clone()
    }
}

impl From<&str> for FieldPath {
    fn from(name: &str) -> Self {
        Self::member(name)
    }
}

impl From<String> for FieldPath {
    fn from(name: String) -> Self {
        Self::member(name)
    }
}

impl From<&String> for FieldPath {
    fn from(name: &String) -> Self {
        Self::member(name.as_str())
    }
}

impl fmt::Display for FieldPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .iter()
            .enumerate()
            .try_for_each(|(position, segment)| match segment {
                Segment::Member(name) if position == 0 => f.write_str(name),
                Segment::Member(name) => write!(f, "{FIELD}{name}"),
                Segment::Index(index) => write!(f, "{INDEX_OPEN}{index}{INDEX_CLOSE}"),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_show_members_and_indexes() {
        let roles = FieldPath::member("clients").index(1).at("roles");
        assert_eq!(roles.to_string(), "clients[1].roles");
        let nested = FieldPath::member("composites").within(&roles);
        assert_eq!(nested.to_string(), "clients[1].roles.composites");
        assert!(FieldPath::root().is_root());
    }
}
