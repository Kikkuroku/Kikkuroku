use std::collections::BTreeSet;

use kc_xmlsec::{Limits, canonicalize, parse};

/// Parses `data` as XML; a document that parses canonicalizes to a document that parses
/// again and canonicalizes to the same text.
pub fn xml(data: &[u8]) {
    let Ok(document) = parse(data, &Limits::default()) else {
        return;
    };
    let inclusive = BTreeSet::new();
    let canonical = canonicalize(document.root(), &inclusive);
    let reparsed = parse(canonical.as_bytes(), &Limits::default())
        .unwrap_or_else(|err| panic!("a canonical form does not parse ({err}): {canonical}"));
    assert_eq!(
        canonicalize(reparsed.root(), &inclusive),
        canonical,
        "canonicalization is not idempotent"
    );
}
