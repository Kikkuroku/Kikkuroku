use std::collections::BTreeSet;
use std::sync::LazyLock;

use kc_crypto::{DecryptionKey, Jwk, from_base64url, generate_key};
use kc_model::Timestamp;
use kc_model::{KeyAlgorithm, KeyMaterial, RealmId, RealmKeyId, TenantContext, TenantId};
use kc_xmlsec::{Limits, canonicalize, decrypt_element, parse, verify_enveloped};

pub(crate) static KEY: LazyLock<Jwk> = LazyLock::new(|| {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    generate_key(
        RealmKeyId::generate(),
        realm,
        KeyAlgorithm::Es256,
        Timestamp::UNIX_EPOCH,
    )
    .and_then(|key| kc_crypto::SigningKey::load(&key))
    .ok()
    .and_then(|key| key.public_jwk())
    .expect("a fresh key has a public JWK")
});

pub(crate) static DECRYPTION_KEY: LazyLock<DecryptionKey> = LazyLock::new(|| {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let key = generate_key(
        RealmKeyId::generate(),
        realm,
        KeyAlgorithm::Rs256,
        Timestamp::UNIX_EPOCH,
    )
    .expect("an RSA key can be generated");
    let KeyMaterial::Pkcs8(der) = key.material else {
        panic!("RSA keys are PKCS #8")
    };
    from_base64url(der.expose())
        .ok()
        .and_then(|der| DecryptionKey::from_pkcs8(&der).ok())
        .expect("an RSA key decrypts")
});

/// Parses `data` as XML; a document that parses canonicalizes to a document that parses
/// again and canonicalizes to the same text, and no element of it verifies or decrypts with
/// our keys.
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
        assert!(
            decrypt_element(
                element,
                std::slice::from_ref(&*DECRYPTION_KEY),
                &Limits::default()
            )
            .is_err(),
            "a fuzzed element decrypted with our key"
        );
    }
}
