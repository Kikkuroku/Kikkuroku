use std::collections::BTreeSet;

use crate::tree::{Attribute, Element, Namespaces, Node};
use crate::vocabulary::{canonical, prefix, separator};

/// Exclusive XML Canonicalization 1.0 without comments (W3C, 2002) of `element` and its
/// descendants. The prefixes in `inclusive` (the `InclusiveNamespaces` `PrefixList`, the
/// empty prefix for `#default`) are rendered wherever they are in scope, as in inclusive
/// canonicalization; every other namespace only where it is visibly used.
pub fn canonicalize(element: &Element, inclusive: &BTreeSet<String>) -> String {
    let mut output = String::new();
    write_element(&mut output, element, inclusive, &Namespaces::new());
    output
}

/// `element` as XML text without a declaration: its exclusive canonical form with every
/// namespace in scope at `element` declared on it.
pub fn serialize(element: &Element) -> String {
    canonicalize(element, &element.namespaces().keys().cloned().collect())
}

/// Writes `element` given the namespaces `rendered` by its output ancestors.
fn write_element(
    output: &mut String,
    element: &Element,
    inclusive: &BTreeSet<String>,
    rendered: &Namespaces,
) {
    let declarations = declarations(element, inclusive, rendered);
    let qualified = qualified_name(element.name().prefix(), element.name().local());
    output.push_str(canonical::START_TAG_OPEN);
    output.push_str(&qualified);
    for (declared, namespace) in &declarations {
        output.push_str(canonical::SPACE);
        output.push_str(canonical::XMLNS);
        if !declared.is_empty() {
            output.push(separator::QNAME);
            output.push_str(declared);
        }
        write_value(output, namespace);
    }
    for attribute in sorted(element.attributes()) {
        output.push_str(canonical::SPACE);
        output.push_str(&qualified_name(
            attribute.name().prefix(),
            attribute.name().local(),
        ));
        write_value(output, attribute.value());
    }
    output.push_str(canonical::TAG_CLOSE);
    let rendered: Namespaces = rendered
        .iter()
        .map(|(declared, namespace)| (declared.clone(), namespace.clone()))
        .chain(declarations)
        .collect();
    for child in element.children() {
        match child {
            Node::Element(child) => write_element(output, child, inclusive, &rendered),
            Node::Text(text) => write_text(output, text),
        }
    }
    output.push_str(canonical::END_TAG_OPEN);
    output.push_str(&qualified);
    output.push_str(canonical::TAG_CLOSE);
}

/// The namespace declarations `element` gets, sorted by prefix: those of the prefixes it and
/// its attributes use and of the `inclusive` prefixes in scope, unless an output ancestor
/// rendered them with the same namespace; `xmlns=""` where an ancestor rendered a default
/// namespace this element is out of.
fn declarations(
    element: &Element,
    inclusive: &BTreeSet<String>,
    rendered: &Namespaces,
) -> Namespaces {
    let used = std::iter::once(element.name().prefix().unwrap_or(prefix::DEFAULT))
        .chain(
            element
                .attributes()
                .iter()
                .filter_map(|attribute| attribute.name().prefix()),
        )
        .filter(|used| *used != prefix::XML);
    let included = inclusive
        .iter()
        .map(String::as_str)
        .filter(|included| element.namespaces().contains_key(*included));
    used.chain(included)
        .collect::<BTreeSet<&str>>()
        .into_iter()
        .filter_map(|declared| {
            let namespace = element.namespace_of(declared).unwrap_or_default();
            let previous = rendered.get(declared).map_or("", String::as_str);
            (namespace != previous).then(|| (declared.to_owned(), namespace.to_owned()))
        })
        .collect()
}

/// Attributes by namespace, then local name; those in no namespace first.
fn sorted(attributes: &[Attribute]) -> Vec<&Attribute> {
    let mut sorted: Vec<&Attribute> = attributes.iter().collect();
    sorted.sort_by(|a, b| {
        (a.name().namespace().unwrap_or_default(), a.name().local())
            .cmp(&(b.name().namespace().unwrap_or_default(), b.name().local()))
    });
    sorted
}

fn qualified_name(prefix: Option<&str>, local: &str) -> String {
    match prefix {
        Some(prefix) => [prefix, local].join(&separator::QNAME.to_string()),
        None => local.to_owned(),
    }
}

/// `="value"` with `&`, `<`, `"`, tab, line feed and carriage return escaped.
fn write_value(output: &mut String, value: &str) {
    output.push_str(canonical::ATTRIBUTE_OPEN);
    for character in value.chars() {
        match character {
            '&' => output.push_str(canonical::AMP),
            '<' => output.push_str(canonical::LT),
            '"' => output.push_str(canonical::QUOT),
            '\t' => output.push_str(canonical::TAB),
            '\n' => output.push_str(canonical::LF),
            '\r' => output.push_str(canonical::CR),
            other => output.push(other),
        }
    }
    output.push_str(canonical::ATTRIBUTE_CLOSE);
}

/// Character data with `&`, `<`, `>` and carriage returns escaped.
fn write_text(output: &mut String, text: &str) {
    for character in text.chars() {
        match character {
            '&' => output.push_str(canonical::AMP),
            '<' => output.push_str(canonical::LT),
            '>' => output.push_str(canonical::GT),
            '\r' => output.push_str(canonical::CR),
            other => output.push(other),
        }
    }
}
