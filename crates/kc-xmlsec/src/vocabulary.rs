//! XML names, namespaces and escapes used by this crate.

/// The namespace the `xml` prefix is bound to (Namespaces in XML 1.0 section 3).
pub const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";
/// The namespace of namespace declarations, which nothing may be bound to.
pub const XMLNS_NAMESPACE: &str = "http://www.w3.org/2000/xmlns/";

pub(crate) mod prefix {
    pub(crate) const XML: &str = "xml";
    pub(crate) const XMLNS: &str = "xmlns";
    /// The default namespace's key among the namespaces in scope.
    pub(crate) const DEFAULT: &str = "";
}

pub(crate) mod separator {
    /// Between a prefix and a local name.
    pub(crate) const QNAME: char = ':';
}

/// The only XML version and encoding documents may declare.
pub(crate) mod declaration {
    pub(crate) const VERSION: &str = "1.0";
    pub(crate) const ENCODING: &str = "utf-8";
}

/// What exclusive canonicalization writes.
pub(crate) mod canonical {
    pub(crate) const START_TAG_OPEN: &str = "<";
    pub(crate) const END_TAG_OPEN: &str = "</";
    pub(crate) const TAG_CLOSE: &str = ">";
    pub(crate) const SPACE: &str = " ";
    pub(crate) const ATTRIBUTE_OPEN: &str = "=\"";
    pub(crate) const ATTRIBUTE_CLOSE: &str = "\"";
    pub(crate) const XMLNS: &str = "xmlns";
    pub(crate) const AMP: &str = "&amp;";
    pub(crate) const LT: &str = "&lt;";
    pub(crate) const GT: &str = "&gt;";
    pub(crate) const QUOT: &str = "&quot;";
    pub(crate) const TAB: &str = "&#x9;";
    pub(crate) const LF: &str = "&#xA;";
    pub(crate) const CR: &str = "&#xD;";
}
