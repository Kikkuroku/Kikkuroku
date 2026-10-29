use kc_xmlsec::Element;

use crate::vocabulary::TRUE;

/// The child elements of `element` named `local` in `namespace`.
pub(crate) fn children<'a>(
    element: &'a Element,
    namespace: &'a str,
    local: &'a str,
) -> impl Iterator<Item = &'a Element> + 'a {
    element
        .child_elements()
        .filter(move |child| child.name().is(Some(namespace), local))
}

/// The first child element of `element` named `local` in `namespace`.
pub(crate) fn child<'a>(
    element: &'a Element,
    namespace: &'a str,
    local: &'a str,
) -> Option<&'a Element> {
    children(element, namespace, local).next()
}

/// Whether `element`'s attribute `name`, an `xs:boolean`, is true.
pub(crate) fn flag(element: &Element, name: &str) -> bool {
    element
        .attribute(None, name)
        .is_some_and(|value| TRUE.contains(&value.trim()))
}
