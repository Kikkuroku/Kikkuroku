use std::sync::LazyLock;

use kc_crypto::{
    SigningKey, UnverifiedJws, from_base32, from_base64, from_base64url, generate_key,
};
use kc_model::Timestamp;
use kc_model::{KeyAlgorithm, RealmId, RealmKeyId, TenantContext, TenantId};

static KEYS: LazyLock<Vec<SigningKey>> = LazyLock::new(|| {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    [
        KeyAlgorithm::Hs256,
        KeyAlgorithm::EdDsa,
        KeyAlgorithm::Es256,
    ]
    .into_iter()
    .map(|algorithm| {
        generate_key(
            RealmKeyId::generate(),
            realm,
            algorithm,
            Timestamp::UNIX_EPOCH,
        )
        .and_then(|key| SigningKey::load(&key))
        .expect("fresh keys load")
    })
    .collect()
});

/// Decodes `data` in every encoding and as a compact JWS; no key of ours may verify it.
pub fn jws(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _decoded = (from_base64url(text), from_base64(text), from_base32(text));
    let Ok(parsed) = UnverifiedJws::parse(text) else {
        return;
    };
    for key in KEYS.iter() {
        assert!(
            parsed.clone().verify(key).is_err(),
            "{} verified a fuzzed JWS",
            key.kid()
        );
        if let Some(jwk) = key.public_jwk() {
            assert!(
                parsed.clone().verify(&jwk).is_err(),
                "the JWK of {} verified a fuzzed JWS",
                key.kid()
            );
        }
    }
}
