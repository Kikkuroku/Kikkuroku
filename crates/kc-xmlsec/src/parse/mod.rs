mod elements;
mod names;
mod scope;

use std::sync::Arc;

use quick_xml::events::Event;
use quick_xml::reader::Reader;

use crate::error::{XmlError, XmlResult};
use crate::limits::Limits;
use crate::tree::{Attribute, Document, Element, Name, Namespaces, Node};

use self::names::{legal, resolved, whitespace};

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
pub(super) struct Open {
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

pub(super) struct Parser<'a> {
    limits: &'a Limits,
    open: Vec<Open>,
    root: Option<Element>,
    elements: usize,
    started: bool,
}

impl<'a> Parser<'a> {
    pub(super) fn new(limits: &'a Limits) -> Self {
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
