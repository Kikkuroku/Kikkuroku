pub(crate) mod filter {
    /// Replaces `{0}`, `{1}`, ... of a message with the filter's arguments.
    pub(crate) const FILL: &str = "fill";
}

pub(crate) mod separator {
    /// Between the language and the further subtags of a locale.
    pub(crate) const LOCALE_SUBTAG: char = '-';
    pub(crate) const PLACEHOLDER_OPEN: char = '{';
    pub(crate) const PLACEHOLDER_CLOSE: char = '}';
}

/// Names of templates that render HTML end with it.
pub(crate) const HTML_EXTENSION: &str = ".html";
