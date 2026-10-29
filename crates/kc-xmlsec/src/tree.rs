use std::collections::BTreeMap;
use std::sync::Arc;

use crate::vocabulary::prefix;

/// A parsed document: its document element. Comments, the XML declaration and whitespace
/// outside the document element are not kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    root: Element,
}

impl Document {
    pub(crate) fn new(root: Element) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Element {
        &self.root
    }
}

/// The name of an element or attribute, with the namespace its prefix is bound to.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name {
    namespace: Option<String>,
    local: String,
    prefix: Option<String>,
}

impl Name {
    pub(crate) fn new(namespace: Option<String>, prefix: Option<String>, local: String) -> Self {
        Self {
            namespace,
            local,
            prefix,
        }
    }

    pub fn namespace(&self) -> Option<&str> {
        self.namespace.as_deref()
    }

    pub fn local(&self) -> &str {
        &self.local
    }

    pub fn prefix(&self) -> Option<&str> {
        self.prefix.as_deref()
    }

    /// Whether this is `local` in `namespace` (`None`: in no namespace).
    pub fn is(&self, namespace: Option<&str>, local: &str) -> bool {
        self.namespace.as_deref() == namespace && self.local == local
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    name: Name,
    value: String,
}

impl Attribute {
    pub(crate) fn new(name: Name, value: String) -> Self {
        Self { name, value }
    }

    pub fn name(&self) -> &Name {
        &self.name
    }

    /// The value after attribute-value normalization (XML 1.0 section 3.3.3).
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// The namespaces in scope at an element: prefix to namespace, the default namespace under
/// the empty prefix, the implicit `xml` prefix left out.
pub type Namespaces = BTreeMap<String, String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    Element(Element),
    /// Character data, references resolved and line ends normalized; adjacent text and CDATA
    /// sections are one node.
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    name: Name,
    namespaces: Arc<Namespaces>,
    attributes: Vec<Attribute>,
    children: Vec<Node>,
}

impl Element {
    pub(crate) fn new(
        name: Name,
        namespaces: Arc<Namespaces>,
        attributes: Vec<Attribute>,
        children: Vec<Node>,
    ) -> Self {
        Self {
            name,
            namespaces,
            attributes,
            children,
        }
    }

    pub fn name(&self) -> &Name {
        &self.name
    }

    /// Every namespace in scope here, declared here or inherited.
    pub fn namespaces(&self) -> &Namespaces {
        &self.namespaces
    }

    /// The namespace `prefix` is bound to here; the empty prefix asks for the default
    /// namespace.
    pub fn namespace_of(&self, prefix: &str) -> Option<&str> {
        self.namespaces
            .get(prefix)
            .map(String::as_str)
            .filter(|namespace| !(prefix == prefix::DEFAULT && namespace.is_empty()))
    }

    /// Attributes other than namespace declarations, in document order.
    pub fn attributes(&self) -> &[Attribute] {
        &self.attributes
    }

    /// The value of the attribute `local` in `namespace` (`None`: in no namespace, as
    /// unprefixed attributes are).
    pub fn attribute(&self, namespace: Option<&str>, local: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|attribute| attribute.name.is(namespace, local))
            .map(Attribute::value)
    }

    pub fn children(&self) -> &[Node] {
        &self.children
    }

    pub fn child_elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|node| match node {
            Node::Element(element) => Some(element),
            Node::Text(_) => None,
        })
    }

    /// The text directly inside this element, without that of child elements.
    pub fn text(&self) -> String {
        self.children
            .iter()
            .filter_map(|node| match node {
                Node::Text(text) => Some(text.as_str()),
                Node::Element(_) => None,
            })
            .collect()
    }
}
