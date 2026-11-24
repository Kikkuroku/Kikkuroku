use std::sync::Arc;

use quick_xml::XmlVersion;
use quick_xml::events::{BytesDecl, BytesStart};

use crate::error::{XmlError, XmlResult};
use crate::tree::Namespaces;
use crate::vocabulary::declaration;

use super::names::{attributes, element_name, legal};
use super::scope::scoped;
use super::{Open, Parser};

impl Parser<'_> {
    /// Only XML 1.0 in UTF-8, declared before anything else.
    pub(super) fn declared(&mut self, decl: &BytesDecl<'_>) -> XmlResult<()> {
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

    pub(super) fn opened(&mut self, start: &BytesStart<'_>) -> XmlResult<Open> {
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
        let namespaces = scoped(inherited, &raw, self.limits.max_namespaces)?;
        let name = element_name(start.name().into_inner(), &namespaces)?;
        let attributes = attributes(&raw, &namespaces)?;
        Ok(Open {
            name,
            namespaces,
            attributes,
            children: Vec::new(),
        })
    }
}
