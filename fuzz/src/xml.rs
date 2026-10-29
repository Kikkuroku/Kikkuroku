use std::collections::BTreeSet;
use std::sync::LazyLock;

use chrono::DateTime;
use kc_crypto::{Jwk, generate_key};
use kc_model::{KeyAlgorithm, RealmId, RealmKeyId, TenantContext, TenantId};
use kc_xmlsec::{Limits, canonicalize, parse, verify_enveloped};

static KEY: LazyLock<Jwk> = LazyLock::new(|| {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    generate_key(
        RealmKeyId::generate(),
        realm,
        KeyAlgorithm::Es256,
        DateTime::UNIX_EPOCH,
    )
    .and_then(|key| kc_crypto::SigningKey::load(&key))
    .ok()
    .and_then(|key| key.public_jwk())
    .expect("a fresh key has a public JWK")
});

/// Parses `data` as XML; a document that parses canonicalizes to a document that parses
/// again and canonicalizes to the same text, and no element of it verifies with our key.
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
    for element in document.root().descendants() {
        assert!(
            verify_enveloped(&document, element, &[&*KEY]).is_err(),
            "a fuzzed element verified with our key"
        );
    }
}
