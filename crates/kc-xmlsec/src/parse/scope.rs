use std::sync::Arc;

use crate::error::{XmlError, XmlResult};
use crate::tree::Namespaces;
use crate::vocabulary::{XML_NAMESPACE, XMLNS_NAMESPACE, prefix};

use super::names::{declared_prefix, ncname};

/// The namespaces in scope at an element with the raw attributes `raw`: `inherited` and its
/// own declarations, which may not bind `xmlns`, bind `xml` elsewhere, bind anything to the
/// `xml` or `xmlns` namespaces, or undeclare a prefix. At most `max` prefixes are in scope;
/// declarations that repeat what is inherited share the inherited scope.
pub(super) fn scoped(
    inherited: Arc<Namespaces>,
    raw: &[(String, String)],
    max: usize,
) -> XmlResult<Arc<Namespaces>> {
    let declared: Vec<(&str, &str)> = raw
        .iter()
        .filter_map(|(key, value)| declared_prefix(key).map(|prefix| (prefix, value.as_str())))
        .collect();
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
    let changing: Vec<(&str, &str)> = declared
        .into_iter()
        .filter(|(declared, namespace)| {
            *declared != prefix::XML
                && inherited.get(*declared).map(String::as_str) != Some(*namespace)
        })
        .collect();
    if changing.is_empty() {
        return Ok(inherited);
    }
    let scope: Namespaces = inherited
        .iter()
        .map(|(prefix, namespace)| (prefix.clone(), namespace.clone()))
        .chain(
            changing
                .into_iter()
                .map(|(prefix, namespace)| (prefix.to_owned(), namespace.to_owned())),
        )
        .collect();
    if scope.len() > max {
        return Err(XmlError::too_large("too many namespaces in scope"));
    }
    Ok(Arc::new(scope))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::XmlErrorKind;

    fn raw(declarations: &[(&str, &str)]) -> Vec<(String, String)> {
        declarations
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn inherited() -> Arc<Namespaces> {
        Arc::new(Namespaces::from([("p".to_owned(), "urn:p".to_owned())]))
    }

    #[test]
    fn elements_declaring_nothing_new_share_the_inherited_scope() {
        let inherited = inherited();
        for same in [
            raw(&[]),
            raw(&[("id", "x")]),
            raw(&[("xmlns:p", "urn:p")]),
            raw(&[("xmlns:xml", XML_NAMESPACE)]),
        ] {
            let scope = scoped(Arc::clone(&inherited), &same, 1).unwrap();
            assert!(Arc::ptr_eq(&scope, &inherited), "{same:?}");
        }
    }

    #[test]
    fn declarations_add_to_and_rebind_the_scope_up_to_the_limit() {
        let rebound = scoped(inherited(), &raw(&[("xmlns:p", "urn:other")]), 1).unwrap();
        assert_eq!(rebound.get("p").map(String::as_str), Some("urn:other"));
        let added = scoped(inherited(), &raw(&[("xmlns", "urn:d")]), 2).unwrap();
        assert_eq!(added.len(), 2);
        let beyond = scoped(inherited(), &raw(&[("xmlns:q", "urn:q")]), 1).unwrap_err();
        assert_eq!(beyond.kind(), XmlErrorKind::TooLarge);
    }

    #[test]
    fn reserved_bindings_are_refused_even_when_repeated() {
        for refused in [
            raw(&[("xmlns:xmlns", "urn:x")]),
            raw(&[("xmlns:xml", "urn:x")]),
            raw(&[("xmlns:q", "")]),
            raw(&[("xmlns:q", XML_NAMESPACE)]),
        ] {
            let error = scoped(inherited(), &refused, 8).unwrap_err();
            assert_eq!(error.kind(), XmlErrorKind::Namespace, "{refused:?}");
        }
    }
}
