use std::sync::Arc;

use crate::tree::{Attribute, Element, Name, Namespaces, Node};

/// An element to write: `prefix:local` with `prefix` bound to `namespace`. Names are vocabulary
/// constants written as given; attribute values and text are escaped when written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementBuilder {
    name: Name,
    attributes: Vec<Attribute>,
    children: Vec<Content>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Content {
    Element(ElementBuilder),
    Text(String),
}

impl ElementBuilder {
    pub fn new(namespace: &'static str, prefix: &'static str, local: &'static str) -> Self {
        Self {
            name: Name::new(
                Some(namespace.to_owned()),
                Some(prefix.to_owned()),
                local.to_owned(),
            ),
            attributes: Vec::new(),
            children: Vec::new(),
        }
    }

    /// With the attribute `local` in no namespace set to `value`, replacing an earlier value.
    #[must_use]
    pub fn with_attribute(self, local: &'static str, value: impl Into<String>) -> Self {
        let value = value.into();
        Self {
            attributes: self
                .attributes
                .into_iter()
                .filter(|attribute| !attribute.name().is(None, local))
                .chain([Attribute::unqualified(local, &value)])
                .collect(),
            ..self
        }
    }

    #[must_use]
    pub fn with_child(self, child: ElementBuilder) -> Self {
        self.with_children([child])
    }

    #[must_use]
    pub fn with_children(self, children: impl IntoIterator<Item = ElementBuilder>) -> Self {
        Self {
            children: self
                .children
                .into_iter()
                .chain(children.into_iter().map(Content::Element))
                .collect(),
            ..self
        }
    }

    #[must_use]
    pub fn with_text(self, text: impl Into<String>) -> Self {
        Self {
            children: self
                .children
                .into_iter()
                .chain([Content::Text(text.into())])
                .collect(),
            ..self
        }
    }

    /// The element, with the namespaces of its ancestors in scope at each one.
    pub fn build(self) -> Element {
        self.scoped(&Arc::new(Namespaces::new()))
    }

    fn scoped(self, outer: &Arc<Namespaces>) -> Element {
        let prefix = self.name.prefix().unwrap_or_default();
        let namespace = self.name.namespace().unwrap_or_default();
        let namespaces = if outer.get(prefix).map(String::as_str) == Some(namespace) {
            Arc::clone(outer)
        } else {
            Arc::new(
                outer
                    .iter()
                    .map(|(bound, namespace)| (bound.clone(), namespace.clone()))
                    .chain([(prefix.to_owned(), namespace.to_owned())])
                    .collect(),
            )
        };
        let children = self
            .children
            .into_iter()
            .map(|content| match content {
                Content::Element(child) => Node::Element(child.scoped(&namespaces)),
                Content::Text(text) => Node::Text(text),
            })
            .collect();
        Element::new(self.name, namespaces, self.attributes, children)
    }
}
