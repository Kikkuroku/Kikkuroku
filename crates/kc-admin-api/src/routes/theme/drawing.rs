//! SVG images as the pages show them: drawings, without scripts, references out of the image or
//! anything else a picture does not need.

use std::fmt;

use kc_xmlsec::{Attribute, Element, Limits, parse};

const SVG: &str = "http://www.w3.org/2000/svg";
/// Skipped whole: editors keep their notes there.
const METADATA: &str = "metadata";
const STYLE: &str = "style";
const HREF: &str = "href";
const EVENT_HANDLER: &str = "on";
const URL: &str = "url(";
const LOCAL: char = '#';
const QUOTES: [char; 2] = ['"', '\''];
const FORBIDDEN: [&str; 2] = ["javascript:", "@import"];

const ELEMENTS: &[&str] = &[
    "svg",
    "g",
    "defs",
    "title",
    "desc",
    METADATA,
    "symbol",
    "use",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "text",
    "tspan",
    "textPath",
    "linearGradient",
    "radialGradient",
    "stop",
    "clipPath",
    "mask",
    "pattern",
    "marker",
    STYLE,
    "filter",
    "feBlend",
    "feColorMatrix",
    "feComponentTransfer",
    "feComposite",
    "feConvolveMatrix",
    "feDiffuseLighting",
    "feDisplacementMap",
    "feDistantLight",
    "feDropShadow",
    "feFlood",
    "feFuncA",
    "feFuncB",
    "feFuncG",
    "feFuncR",
    "feGaussianBlur",
    "feMerge",
    "feMergeNode",
    "feMorphology",
    "feOffset",
    "fePointLight",
    "feSpecularLighting",
    "feSpotLight",
    "feTile",
    "feTurbulence",
];

/// What makes an SVG image more than a drawing.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Excess {
    Malformed(String),
    Element(String),
    Attribute(String),
    Reference,
}

impl fmt::Display for Excess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(reason) => write!(f, "is not a plain XML document: {reason}"),
            Self::Element(name) => write!(f, "holds the element {name}"),
            Self::Attribute(name) => write!(f, "holds the attribute {name}"),
            Self::Reference => f.write_str("refers outside itself"),
        }
    }
}

/// Fails unless `content`, at most `max_bytes` long, is an SVG drawing.
pub(super) fn drawing(content: &[u8], max_bytes: usize) -> Result<(), Excess> {
    let limits = Limits {
        max_bytes,
        ..Limits::default()
    };
    let document = parse(content, &limits).map_err(|error| Excess::Malformed(error.to_string()))?;
    element(document.root())
}

fn element(element: &Element) -> Result<(), Excess> {
    let name = element.name();
    if name.namespace() != Some(SVG) || !ELEMENTS.contains(&name.local()) {
        return Err(Excess::Element(name.local().to_owned()));
    }
    if name.local() == METADATA {
        return Ok(());
    }
    element.attributes().iter().try_for_each(attribute)?;
    if name.local() == STYLE {
        text(&element.text())?;
    }
    element.child_elements().try_for_each(self::element)
}

fn attribute(attribute: &Attribute) -> Result<(), Excess> {
    let name = attribute.name().local();
    if name.to_ascii_lowercase().starts_with(EVENT_HANDLER) {
        return Err(Excess::Attribute(name.to_owned()));
    }
    if name == HREF && !attribute.value().trim_start().starts_with(LOCAL) {
        return Err(Excess::Reference);
    }
    text(attribute.value())
}

/// Refuses script URLs, style imports and `url(…)` references to anything but the image's own
/// elements.
fn text(text: &str) -> Result<(), Excess> {
    let lower = text.to_ascii_lowercase();
    let local = |after: &str| {
        after
            .trim_start()
            .trim_start_matches(QUOTES)
            .starts_with(LOCAL)
    };
    if FORBIDDEN.iter().any(|forbidden| lower.contains(forbidden))
        || !lower.split(URL).skip(1).all(local)
    {
        return Err(Excess::Reference);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: usize = 1 << 16;

    fn checked(svg: &str) -> Result<(), Excess> {
        drawing(svg.as_bytes(), MAX)
    }

    #[test]
    fn drawings_pass() {
        let drawing = r##"<?xml version="1.0" encoding="UTF-8"?><svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 10 10">
            <metadata><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"/></metadata>
            <style>.a { fill: url(#g); }</style>
            <defs><linearGradient id="g"><stop offset="0" stop-color="#fff"/></linearGradient></defs>
            <g class="a" style="fill: url('#g')"><path d="M0 0h10v10z"/><use xlink:href="#g"/></g>
            <text x="1" y="9">Acme</text>
        </svg>"##;
        assert_eq!(checked(drawing), Ok(()));
    }

    #[test]
    fn scripts_handlers_and_references_out_are_refused() {
        let svg = |inner: &str| format!(r#"<svg xmlns="http://www.w3.org/2000/svg">{inner}</svg>"#);
        assert_eq!(
            checked(&svg("<script>alert(1)</script>")),
            Err(Excess::Element("script".to_owned()))
        );
        assert_eq!(
            checked(&svg("<foreignObject/>")),
            Err(Excess::Element("foreignObject".to_owned()))
        );
        assert_eq!(
            checked(&svg(r#"<rect onclick="alert(1)"/>"#)),
            Err(Excess::Attribute("onclick".to_owned()))
        );
        for reference in [
            r#"<use href="https://example.com/a.svg#x"/>"#,
            r#"<use href="javascript:alert(1)"/>"#,
            r#"<rect fill="url(https://example.com/x)"/>"#,
            "<style>@import 'https://example.com/a.css';</style>",
            r#"<style>rect { fill: url("data:image/svg+xml,x") }</style>"#,
        ] {
            assert_eq!(
                checked(&svg(reference)),
                Err(Excess::Reference),
                "{reference}"
            );
        }
        assert_eq!(
            checked(r#"<svg xmlns="http://www.w3.org/1999/xhtml"/>"#),
            Err(Excess::Element("svg".to_owned()))
        );
    }

    #[test]
    fn document_types_and_oversized_images_are_refused() {
        let declared =
            r#"<!DOCTYPE svg [<!ENTITY x "y">]><svg xmlns="http://www.w3.org/2000/svg"/>"#;
        assert!(matches!(checked(declared), Err(Excess::Malformed(_))));
        let large = format!(
            r#"<svg xmlns="http://www.w3.org/2000/svg"><desc>{}</desc></svg>"#,
            "x".repeat(MAX)
        );
        assert!(matches!(checked(&large), Err(Excess::Malformed(_))));
    }
}
