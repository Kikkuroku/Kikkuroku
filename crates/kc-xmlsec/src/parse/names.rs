use std::sync::Arc;

use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::BytesRef;

use crate::error::{XmlError, XmlResult};
use crate::tree::{Attribute, Name, Namespaces};
use crate::vocabulary::{XML_NAMESPACE, XMLNS_NAMESPACE, prefix, separator};

/// The text a character reference or predefined entity stands for.
pub(super) fn resolved(reference: &BytesRef<'_>) -> XmlResult<String> {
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
pub(super) fn scoped(
    inherited: Arc<Namespaces>,
    raw: &[(String, String)],
) -> XmlResult<Arc<Namespaces>> {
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

pub(super) fn element_name(raw: &str, namespaces: &Namespaces) -> XmlResult<Name> {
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
pub(super) fn attributes(
    raw: &[(String, String)],
    namespaces: &Namespaces,
) -> XmlResult<Vec<Attribute>> {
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
pub(super) fn legal(character: char) -> bool {
    matches!(
        character,
        '\u{9}' | '\u{a}' | '\u{d}' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..
    )
}

/// XML 1.0 `S`.
pub(super) fn whitespace(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\r')
}
