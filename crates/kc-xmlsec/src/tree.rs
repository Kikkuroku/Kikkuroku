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

    /// Whether `element` is one of this document's elements (the same one, not an equal one).
    pub fn holds(&self, element: &Element) -> bool {
        self.root
            .descendants()
            .any(|candidate| std::ptr::eq(candidate, element))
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

    /// An attribute in no namespace.
    pub(crate) fn unqualified(local: &str, value: &str) -> Self {
        Self::new(Name::new(None, None, local.to_owned()), value.to_owned())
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

    /// This element and every element inside it, in document order.
    pub fn descendants(&self) -> impl Iterator<Item = &Element> {
        let mut pending = vec![self];
        std::iter::from_fn(move || {
            let next = pending.pop()?;
            pending.extend(next.child_elements().collect::<Vec<_>>().into_iter().rev());
            Some(next)
        })
    }

    /// This element below an element with `outer` in scope: each element of it keeps its own
    /// bindings and gains those of `outer` for prefixes it does not bind.
    pub(crate) fn within(&self, outer: &Namespaces) -> Element {
        let namespaces: Arc<Namespaces> = Arc::new(
            outer
                .iter()
                .chain(self.namespaces.iter())
                .map(|(bound, namespace)| (bound.clone(), namespace.clone()))
                .collect(),
        );
        Self {
            name: self.name.clone(),
            attributes: self.attributes.clone(),
            children: self
                .children
                .iter()
                .map(|node| match node {
                    Node::Element(child) => Node::Element(child.within(&namespaces)),
                    Node::Text(text) => Node::Text(text.clone()),
                })
                .collect(),
            namespaces,
        }
    }

    /// This element without its child `removed` (the same one, not an equal one).
    pub(crate) fn without_child(&self, removed: &Element) -> Element {
        Self {
            children: self
                .children
                .iter()
                .filter(
                    |node| !matches!(node, Node::Element(child) if std::ptr::eq(child, removed)),
                )
                .cloned()
                .collect(),
            ..self.clone()
        }
    }

    /// This element with `child` inserted among its children at `index`.
    pub(crate) fn with_child_at(&self, index: usize, child: Element) -> Element {
        let (before, after) = self
            .children
            .split_at_checked(index)
            .unwrap_or((&self.children, &[]));
        Self {
            children: before
                .iter()
                .cloned()
                .chain([Node::Element(child)])
                .chain(after.iter().cloned())
                .collect(),
            ..self.clone()
        }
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
