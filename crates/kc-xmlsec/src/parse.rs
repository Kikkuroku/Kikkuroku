use std::sync::Arc;

use quick_xml::XmlVersion;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesDecl, BytesRef, BytesStart, Event};
use quick_xml::reader::Reader;

use crate::error::{XmlError, XmlResult};
use crate::limits::Limits;
use crate::tree::{Attribute, Document, Element, Name, Namespaces, Node};
use crate::vocabulary::{XML_NAMESPACE, XMLNS_NAMESPACE, declaration, prefix, separator};

const BYTE_ORDER_MARK: char = '\u{feff}';

/// Parses `xml` strictly: well-formed XML 1.0 in UTF-8 within `limits`, every prefix bound,
/// no document type declaration, no entities besides the predefined ones and character
/// references, no processing instructions. Comments are dropped.
pub fn parse(xml: &[u8], limits: &Limits) -> XmlResult<Document> {
    if xml.len() > limits.max_bytes {
        return Err(XmlError::too_large("the document is too large"));
    }
    let text =
        std::str::from_utf8(xml).map_err(|_| XmlError::malformed("the document is not UTF-8"))?;
    let text = text.strip_prefix(BYTE_ORDER_MARK).unwrap_or(text);
    let mut reader = Reader::from_str(text);
    let config = reader.config_mut();
    config.check_comments = true;
    config.check_end_names = true;
    Parser::new(limits).run(&mut reader)
}

/// An element whose end tag has not been read yet.
struct Open {
    name: Name,
    namespaces: Arc<Namespaces>,
    attributes: Vec<Attribute>,
    children: Vec<Node>,
}

impl Open {
    fn closed(self) -> Element {
        Element::new(self.name, self.namespaces, self.attributes, self.children)
    }

    fn push_text(&mut self, text: &str) {
        match self.children.last_mut() {
            Some(Node::Text(previous)) => previous.push_str(text),
            Some(Node::Element(_)) | None => self.children.push(Node::Text(text.to_owned())),
        }
    }
}

struct Parser<'a> {
    limits: &'a Limits,
    open: Vec<Open>,
    root: Option<Element>,
    elements: usize,
    started: bool,
}

impl<'a> Parser<'a> {
    fn new(limits: &'a Limits) -> Self {
        Self {
            limits,
            open: Vec::new(),
            root: None,
            elements: 0,
            started: false,
        }
    }

    fn run(mut self, reader: &mut Reader<&[u8]>) -> XmlResult<Document> {
        loop {
            match reader.read_event()? {
                Event::Decl(decl) => self.declared(&decl)?,
                Event::DocType(_) => {
                    return Err(XmlError::forbidden("document type declarations"));
                }
                Event::PI(_) => return Err(XmlError::forbidden("processing instructions")),
                Event::Comment(_) => self.started = true,
                Event::Start(start) => {
                    let open = self.opened(&start)?;
                    self.open.push(open);
                }
                Event::Empty(start) => {
                    let element = self.opened(&start)?.closed();
                    self.attach(element)?;
                }
                Event::End(_) => {
                    let open = self
                        .open
                        .pop()
                        .ok_or_else(|| XmlError::malformed("an end tag without start tag"))?;
                    self.attach(open.closed())?;
                }
                Event::Text(text) => self.text(&text.xml10_content())?,
                Event::CData(data) => self.text(&data.xml10_content())?,
                Event::GeneralRef(reference) => self.text(&resolved(&reference)?)?,
                Event::Eof => break,
            }
        }
        match (self.open.is_empty(), self.root) {
            (true, Some(root)) => Ok(Document::new(root)),
            (false, _) => Err(XmlError::malformed("an element is not closed")),
            (true, None) => Err(XmlError::malformed("the document has no element")),
        }
    }

    /// Only XML 1.0 in UTF-8, declared before anything else.
    fn declared(&mut self, decl: &BytesDecl<'_>) -> XmlResult<()> {
        if self.started {
            return Err(XmlError::malformed("the XML declaration is not first"));
        }
        self.started = true;
        let version = decl.version()?;
        if version != declaration::VERSION {
            return Err(XmlError::forbidden("XML versions besides 1.0"));
        }
        match decl
            .encoding()
            .transpose()
            .map_err(quick_xml::Error::from)?
        {
            Some(encoding) if !encoding.eq_ignore_ascii_case(declaration::ENCODING) => {
                Err(XmlError::forbidden("encodings besides UTF-8"))
            }
            Some(_) | None => Ok(()),
        }
    }

    fn opened(&mut self, start: &BytesStart<'_>) -> XmlResult<Open> {
        self.started = true;
        if self.root.is_some() && self.open.is_empty() {
            return Err(XmlError::malformed("more than one document element"));
        }
        self.elements = self.elements.saturating_add(1);
        if self.elements > self.limits.max_elements {
            return Err(XmlError::too_large("too many elements"));
        }
        if self.open.len() >= self.limits.max_depth {
            return Err(XmlError::too_large("elements are nested too deeply"));
        }
        let raw = start
            .attributes()
            .with_checks(true)
            .map(|attribute| {
                let attribute = attribute.map_err(quick_xml::Error::from)?;
                let value = attribute.normalized_value(XmlVersion::Implicit1_0)?;
                Ok((attribute.key.into_inner().to_owned(), value.into_owned()))
            })
            .collect::<XmlResult<Vec<(String, String)>>>()?;
        if raw.len() > self.limits.max_attributes {
            return Err(XmlError::too_large("too many attributes"));
        }
        if let Some((_, value)) = raw.iter().find(|(_, value)| !value.chars().all(legal)) {
            return Err(XmlError::malformed(format!(
                "an attribute value has characters XML does not allow: {value:?}"
            )));
        }
        let inherited = self.open.last().map_or_else(
            || Arc::new(Namespaces::new()),
            |parent| Arc::clone(&parent.namespaces),
        );
        let namespaces = scoped(inherited, &raw)?;
        let name = element_name(start.name().into_inner(), &namespaces)?;
        let attributes = attributes(&raw, &namespaces)?;
        Ok(Open {
            name,
            namespaces,
            attributes,
            children: Vec::new(),
        })
    }

    fn attach(&mut self, element: Element) -> XmlResult<()> {
        match self.open.last_mut() {
            Some(parent) => {
                parent.children.push(Node::Element(element));
                Ok(())
            }
            None if self.root.is_none() => {
                self.root = Some(element);
                Ok(())
            }
            None => Err(XmlError::malformed("more than one document element")),
        }
    }

    /// Character data; outside the document element only whitespace.
    fn text(&mut self, text: &str) -> XmlResult<()> {
        self.started = true;
        if !text.chars().all(legal) {
            return Err(XmlError::malformed(
                "the text has characters XML does not allow",
            ));
        }
        match self.open.last_mut() {
            Some(open) => {
                open.push_text(text);
                Ok(())
            }
            None if text.chars().all(whitespace) => Ok(()),
            None => Err(XmlError::malformed("text outside the document element")),
        }
    }
}

/// The text a character reference or predefined entity stands for.
fn resolved(reference: &BytesRef<'_>) -> XmlResult<String> {
    if reference.is_char_ref() {
        return reference
            .resolve_char_ref()?
            .filter(|character| legal(*character))
            .map(String::from)
            .ok_or_else(|| XmlError::malformed("a character reference XML does not allow"));
    }
    let name = reference.xml10_content();
    resolve_predefined_entity(&name)
        .map(str::to_owned)
        .ok_or_else(|| XmlError::forbidden(format!("the entity &{name};")))
}

/// The namespaces in scope at an element with the raw attributes `raw`: `inherited` and its
/// own declarations, which may not bind `xmlns`, bind `xml` elsewhere, bind anything to the
/// `xml` or `xmlns` namespaces, or undeclare a prefix.
fn scoped(inherited: Arc<Namespaces>, raw: &[(String, String)]) -> XmlResult<Arc<Namespaces>> {
    let declared: Vec<(&str, &str)> = raw
        .iter()
        .filter_map(|(key, value)| declared_prefix(key).map(|prefix| (prefix, value.as_str())))
        .collect();
    if declared.is_empty() {
        return Ok(inherited);
    }
    for (declared, namespace) in &declared {
        let reserved = *namespace == XML_NAMESPACE || *namespace == XMLNS_NAMESPACE;
        let valid = match *declared {
            prefix::XMLNS => false,
            prefix::XML => *namespace == XML_NAMESPACE,
            prefix::DEFAULT => !reserved,
            _ => !reserved && !namespace.is_empty() && ncname(declared),
        };
        if !valid {
            return Err(XmlError::namespace(format!(
                "the prefix {declared:?} cannot be bound to {namespace:?}"
            )));
        }
    }
    Ok(Arc::new(
        inherited
            .iter()
            .map(|(prefix, namespace)| (prefix.clone(), namespace.clone()))
            .chain(
                declared
                    .into_iter()
                    .filter(|(declared, _)| *declared != prefix::XML)
                    .map(|(prefix, namespace)| (prefix.to_owned(), namespace.to_owned())),
            )
            .collect(),
    ))
}

/// The prefix `key` declares when it is a namespace declaration; the empty prefix for the
/// default namespace.
fn declared_prefix(key: &str) -> Option<&str> {
    if key == prefix::XMLNS {
        return Some(prefix::DEFAULT);
    }
    key.split_once(separator::QNAME)
        .filter(|(prefix, _)| *prefix == prefix::XMLNS)
        .map(|(_, declared)| declared)
}

fn element_name(raw: &str, namespaces: &Namespaces) -> XmlResult<Name> {
    let (prefix, local) = qualified(raw)?;
    let namespace = match prefix {
        None => namespaces
            .get(prefix::DEFAULT)
            .filter(|namespace| !namespace.is_empty())
            .cloned(),
        Some(prefix::XMLNS) => {
            return Err(XmlError::namespace("elements cannot have the xmlns prefix"));
        }
        Some(bound) => Some(bound_namespace(bound, namespaces)?),
    };
    Ok(Name::new(
        namespace,
        prefix.map(str::to_owned),
        local.to_owned(),
    ))
}

/// The attributes besides namespace declarations; unprefixed ones are in no namespace. Two
/// attributes with one expanded name are refused.
fn attributes(raw: &[(String, String)], namespaces: &Namespaces) -> XmlResult<Vec<Attribute>> {
    let attributes = raw
        .iter()
        .filter(|(key, _)| declared_prefix(key).is_none())
        .map(|(key, value)| {
            let (prefix, local) = qualified(key)?;
            let namespace = prefix
                .map(|bound| bound_namespace(bound, namespaces))
                .transpose()?;
            Ok(Attribute::new(
                Name::new(namespace, prefix.map(str::to_owned), local.to_owned()),
                value.clone(),
            ))
        })
        .collect::<XmlResult<Vec<Attribute>>>()?;
    let repeated = attributes.iter().enumerate().any(|(index, attribute)| {
        attributes.iter().take(index).any(|earlier| {
            earlier.name().namespace() == attribute.name().namespace()
                && earlier.name().local() == attribute.name().local()
        })
    });
    if repeated {
        Err(XmlError::namespace("two attributes with one expanded name"))
    } else {
        Ok(attributes)
    }
}

fn bound_namespace(bound: &str, namespaces: &Namespaces) -> XmlResult<String> {
    if bound == prefix::XML {
        return Ok(XML_NAMESPACE.to_owned());
    }
    namespaces
        .get(bound)
        .filter(|_| bound != prefix::DEFAULT)
        .cloned()
        .ok_or_else(|| XmlError::namespace(format!("the prefix {bound:?} is not declared")))
}

/// The prefix and local name of `raw`, a qualified name.
fn qualified(raw: &str) -> XmlResult<(Option<&str>, &str)> {
    let parts = match raw.split_once(separator::QNAME) {
        Some((prefix, local)) => (Some(prefix), local),
        None => (None, raw),
    };
    let valid = parts.0.is_none_or(ncname) && ncname(parts.1);
    if valid {
        Ok(parts)
    } else {
        Err(XmlError::malformed(format!("{raw:?} is no qualified name")))
    }
}

/// A name without colons (Namespaces in XML 1.0 `NCName`).
fn ncname(name: &str) -> bool {
    let mut characters = name.chars();
    characters.next().is_some_and(|first| {
        (first.is_alphabetic() || first == '_' || !first.is_ascii())
            && characters.all(|next| {
                next.is_alphanumeric() || matches!(next, '_' | '-' | '.') || !next.is_ascii()
            })
    })
}

/// XML 1.0 `Char`.
fn legal(character: char) -> bool {
    matches!(
        character,
        '\u{9}' | '\u{a}' | '\u{d}' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..
    )
}

/// XML 1.0 `S`.
fn whitespace(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\r')
}
