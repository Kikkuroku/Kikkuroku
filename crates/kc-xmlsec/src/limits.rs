/// Bounds on a document; parses beyond them fail with
/// [`XmlErrorKind::TooLarge`](crate::XmlErrorKind::TooLarge).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Bytes of the whole document.
    pub max_bytes: usize,
    /// Elements nested in one another, the document element counting as one.
    pub max_depth: usize,
    /// Elements in the whole document.
    pub max_elements: usize,
    /// Attributes and namespace declarations of one element.
    pub max_attributes: usize,
    /// Namespace prefixes in scope at one element, the default namespace counting as one.
    /// Every element that declares a namespace keeps a scope of its own, so this bounds what
    /// a document of `max_elements` small elements makes the parser hold.
    pub max_namespaces: usize,
}

const DEFAULT_MAX_BYTES: usize = 1 << 20;
const DEFAULT_MAX_DEPTH: usize = 64;
const DEFAULT_MAX_ELEMENTS: usize = 10_000;
const DEFAULT_MAX_ATTRIBUTES: usize = 64;
const DEFAULT_MAX_NAMESPACES: usize = 32;

/// 1 MiB, 64 levels, 10 000 elements, 64 attributes per element, 32 namespace prefixes in
/// scope: room for SAML messages and metadata.
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            max_depth: DEFAULT_MAX_DEPTH,
            max_elements: DEFAULT_MAX_ELEMENTS,
            max_attributes: DEFAULT_MAX_ATTRIBUTES,
            max_namespaces: DEFAULT_MAX_NAMESPACES,
        }
    }
}
