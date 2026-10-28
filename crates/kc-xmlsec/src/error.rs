use std::error::Error;
use std::fmt;

/// Why a document was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlError {
    kind: XmlErrorKind,
    message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum XmlErrorKind {
    /// Not well-formed XML 1.0 in UTF-8.
    Malformed,
    /// Well-formed, but using what this parser does not take: document type declarations,
    /// entities besides the predefined ones, processing instructions.
    Forbidden,
    /// A prefix that is not declared, or a declaration that is not allowed.
    Namespace,
    /// Beyond the [`Limits`](crate::Limits) of the parse.
    TooLarge,
}

impl XmlError {
    pub(crate) fn new(kind: XmlErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub(crate) fn malformed(message: impl Into<String>) -> Self {
        Self::new(XmlErrorKind::Malformed, message)
    }

    pub(crate) fn forbidden(message: impl Into<String>) -> Self {
        Self::new(XmlErrorKind::Forbidden, message)
    }

    pub(crate) fn namespace(message: impl Into<String>) -> Self {
        Self::new(XmlErrorKind::Namespace, message)
    }

    pub(crate) fn too_large(message: impl Into<String>) -> Self {
        Self::new(XmlErrorKind::TooLarge, message)
    }

    pub fn kind(&self) -> XmlErrorKind {
        self.kind
    }
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for XmlError {}

impl From<quick_xml::Error> for XmlError {
    fn from(err: quick_xml::Error) -> Self {
        Self::malformed(err.to_string())
    }
}

pub type XmlResult<T> = Result<T, XmlError>;
