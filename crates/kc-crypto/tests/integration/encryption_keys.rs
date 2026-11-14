use aws_lc_rs::rsa::{OAEP_SHA256_MGF1SHA256, OaepPublicEncryptingKey, PublicEncryptingKey};
use chrono::{TimeZone, Utc};
use kc_crypto::{
    DecryptionKey, JwkParams, KeyRing, OaepHash, SigningKey, from_base64url, generate_key,
};
use kc_model::{
    EncryptionAlgorithm, KeyAlgorithm, KeyStatus, RealmContext, RealmId, RealmKey,
    RealmKeyAlgorithm, RealmKeyId, TenantContext, TenantId,
};

const SECRET: &[u8] = b"a data key of 32 bytes, for AES";

fn realm() -> RealmContext {
    TenantContext::new(TenantId::generate()).realm(RealmId::generate())
}

fn key(algorithm: impl Into<RealmKeyAlgorithm>) -> RealmKey {
    let created_at = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    generate_key(RealmKeyId::generate(), realm(), algorithm, created_at).unwrap()
}

/// `plaintext` encrypted with RSA-OAEP (SHA-256) for the key of `decryption`'s certificate.
fn encrypted_for(decryption: &DecryptionKey, plaintext: &[u8]) -> Vec<u8> {
    let certificate = decryption.certificate().unwrap();
    let public = OaepPublicEncryptingKey::new(
        PublicEncryptingKey::from_der(certificate.public_key_info()).unwrap(),
    )
    .unwrap();
    let mut ciphertext = vec![0; public.ciphertext_size()];
    public
        .encrypt(&OAEP_SHA256_MGF1SHA256, plaintext, &mut ciphertext, None)
        .unwrap()
        .to_vec()
}

#[test]
fn encryption_keys_decrypt_and_never_sign() {
    let signing = key(KeyAlgorithm::Rs256);
    let encryption = key(EncryptionAlgorithm::RsaOaep);
    assert_eq!(encryption.algorithm, EncryptionAlgorithm::RsaOaep.into());
    assert!(encryption.certificate.is_some());
    assert!(SigningKey::load(&encryption).is_err());
    assert!(DecryptionKey::load(&signing).is_err());

    let ring = KeyRing::load(&[signing.clone(), encryption.clone()]).unwrap();
    let preferred = ring.encrypted_for().unwrap();
    assert_eq!(preferred.kid(), encryption.kid);
    assert_eq!(ring.decryption().len(), 1);
    let published = ring.jwks();
    let listed = published
        .find(&encryption.kid)
        .expect("the JWKS lists the key content is encrypted for");
    assert_eq!(listed.usage.as_deref(), Some("enc"));
    assert_eq!(
        published.signing_key(Some(&encryption.kid)),
        None,
        "it is no signing key"
    );
    let jwk = preferred.public_jwk().unwrap();
    assert_eq!(jwk.usage.as_deref(), Some("enc"));
    assert_eq!(jwk.kid.as_deref(), Some(encryption.kid.as_str()));

    let ciphertext = encrypted_for(preferred, SECRET);
    assert_eq!(
        preferred.decrypt(OaepHash::Sha256, &ciphertext).as_deref(),
        Some(SECRET)
    );
    assert_eq!(preferred.decrypt(OaepHash::Sha1, &ciphertext), None);
    let other = KeyRing::load(&[key(EncryptionAlgorithm::RsaOaep)]).unwrap();
    assert_eq!(
        other.decryption()[0].decrypt(OaepHash::Sha256, &ciphertext),
        None
    );
}

#[test]
fn passive_encryption_keys_only_decrypt() {
    let passive = key(EncryptionAlgorithm::RsaOaep).with_status(KeyStatus::Passive);
    let disabled = key(EncryptionAlgorithm::RsaOaep).with_status(KeyStatus::Disabled);
    let ring = KeyRing::load(&[passive.clone(), disabled]).unwrap();
    assert!(ring.encrypted_for().is_none());
    let [only] = ring.decryption() else {
        panic!("one decryption key")
    };
    assert_eq!(only.kid(), passive.kid);
}

#[test]
fn rsa_keys_of_new_realms_have_3072_bits() {
    let modulus_bits = |algorithm: KeyAlgorithm| {
        let signer = SigningKey::load(&key(algorithm)).unwrap();
        match signer.public_jwk().unwrap().params {
            JwkParams::Rsa { n, .. } => from_base64url(&n).unwrap().len() * 8,
            _ => 0,
        }
    };
    for algorithm in [
        KeyAlgorithm::Rs256,
        KeyAlgorithm::Ps256,
        KeyAlgorithm::Rs384,
        KeyAlgorithm::Ps384,
    ] {
        assert_eq!(modulus_bits(algorithm), 3072, "{algorithm:?}");
    }
    assert_eq!(modulus_bits(KeyAlgorithm::Rs512), 4096);
    let decryption = DecryptionKey::load(&key(EncryptionAlgorithm::RsaOaep)).unwrap();
    let certificate = decryption.certificate().unwrap();
    let public = PublicEncryptingKey::from_der(certificate.public_key_info()).unwrap();
    assert_eq!(public.key_size_bits(), 3072);
}
