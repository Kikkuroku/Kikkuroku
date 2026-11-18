use crate::vocabulary::separator::RESOURCE_PATH as SEPARATOR;

/// The resource path of an admin event and the paths below it: `clients/1` covers `clients/1`
/// and `clients/1/roles/a`, not `clients/10`. Never empty, without separators at its ends.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourcePathPrefix(String);

impl ResourcePathPrefix {
    /// `path` without separators at its ends; `None` when nothing else is left.
    #[must_use]
    pub fn new(path: &str) -> Option<Self> {
        let trimmed = path.trim_matches(SEPARATOR);
        (!trimmed.is_empty()).then(|| Self(trimmed.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `path` is this one or lies below it.
    #[must_use]
    pub fn covers(&self, path: &str) -> bool {
        path.strip_prefix(self.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(SEPARATOR))
    }

    /// The beginning of every path below this one.
    #[must_use]
    pub fn below(&self) -> String {
        [self.as_str(), &SEPARATOR.to_string()].concat()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_cover_whole_segments() {
        let clients = ResourcePathPrefix::new("/clients/1/").unwrap();
        assert_eq!(clients.as_str(), "clients/1");
        assert!(clients.covers("clients/1"));
        assert!(clients.covers("clients/1/roles/a"));
        assert!(!clients.covers("clients/10"));
        assert!(!clients.covers("clients"));
        assert!(!clients.covers("users/clients/1"));
        assert_eq!(clients.below(), "clients/1/");
        assert_eq!(ResourcePathPrefix::new("/"), None);
        assert_eq!(ResourcePathPrefix::new(""), None);
    }
}
