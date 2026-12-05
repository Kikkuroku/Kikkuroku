use chrono::Utc;
use kc_model::{
    ContentEncryptionAlgorithm, EncryptionAlgorithm, KeyManagementAlgorithm, RealmId, RealmKeyId,
    TenantContext, TenantId,
};

use super::rfc7516::{COMPACT, PLAINTEXT, pkcs8};
use super::*;
use crate::generate_key;

/// A realm encryption key, and the key content is encrypted for it with.
fn realm_key() -> (DecryptionKey, EncryptionKey) {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let key = generate_key(
        RealmKeyId::generate(),
        realm,
        EncryptionAlgorithm::RsaOaep,
        Utc::now(),
    )
    .unwrap();
    let decryption = DecryptionKey::load(&key).unwrap();
    let encryption = EncryptionKey::from_jwk(&decryption.public_jwk().unwrap()).unwrap();
    (decryption, encryption)
}

#[test]
fn unnamed_keys_are_tried_only_up_to_the_limit() {
    let ring: Vec<(DecryptionKey, EncryptionKey)> = (0..=MAX_UNNAMED_KEY_ATTEMPTS)
        .map(|_| realm_key())
        .collect();
    let (keys, recipients): (Vec<_>, Vec<_>) = ring.into_iter().unzip();
    let sealed = |recipient: &EncryptionKey, named: bool| {
        let header = JweHeader::new(
            KeyManagementAlgorithm::RsaOaep256,
            ContentEncryptionAlgorithm::A256Gcm,
            recipient,
        );
        let header = JweHeader {
            kid: header.kid.filter(|_| named),
            ..header
        };
        EncryptedJwe::parse(&encrypt(&header, b"claims", recipient).unwrap()).unwrap()
    };
    let (within, beyond) = (
        &recipients[MAX_UNNAMED_KEY_ATTEMPTS - 1],
        &recipients[MAX_UNNAMED_KEY_ATTEMPTS],
    );
    assert_eq!(sealed(within, false).decrypt(&keys).unwrap(), b"claims");
    assert!(sealed(beyond, false).decrypt(&keys).is_err());
    assert_eq!(sealed(beyond, true).decrypt(&keys).unwrap(), b"claims");
}

#[test]
fn another_implementations_jwe_decrypts() {
    let key = DecryptionKey::from_pkcs8(&pkcs8()).unwrap();
    let jwe = EncryptedJwe::parse(COMPACT).unwrap();
    assert_eq!(jwe.header().alg, KeyManagementAlgorithm::RsaOaep);
    assert_eq!(jwe.header().enc, ContentEncryptionAlgorithm::A256Gcm);
    assert_eq!(jwe.decrypt(&[key]).unwrap(), PLAINTEXT.as_bytes());
}

#[test]
fn every_algorithm_decrypts_what_it_encrypted() {
    let (decryption, encryption) = realm_key();
    let keys = [decryption];
    for alg in KeyManagementAlgorithm::ALL {
        for enc in ContentEncryptionAlgorithm::ALL {
            let header = JweHeader::new(alg, enc, &encryption).with_cty("JWT");
            let compact = encrypt(&header, b"claims", &encryption).unwrap();
            assert!(is_jwe(&compact));
            let parsed = EncryptedJwe::parse(&compact).unwrap();
            assert_eq!(parsed.header(), &header);
            assert_eq!(parsed.decrypt(&keys).unwrap(), b"claims", "{alg:?} {enc:?}");
        }
    }
}

#[test]
fn changed_or_misaddressed_content_does_not_decrypt() {
    let (decryption, encryption) = realm_key();
    let keys = [decryption];
    let header = JweHeader::new(
        KeyManagementAlgorithm::RsaOaep256,
        ContentEncryptionAlgorithm::A128CbcHs256,
        &encryption,
    );
    let compact = encrypt(&header, b"claims", &encryption).unwrap();
    let parts: Vec<&str> = compact.split('.').collect();

    let other_header = base64url(
        &serde_json::to_vec(&JweHeader {
            typ: Some("JWT".to_owned()),
            ..header.clone()
        })
        .unwrap(),
    );
    let reheaded = [
        other_header.as_str(),
        parts[1],
        parts[2],
        parts[3],
        parts[4],
    ]
    .join(".");
    assert!(
        EncryptedJwe::parse(&reheaded)
            .unwrap()
            .decrypt(&keys)
            .is_err(),
        "header"
    );

    let flipped = base64url(&[from_base64url(parts[3]).unwrap(), vec![0]].concat());
    let changed = [parts[0], parts[1], parts[2], &flipped, parts[4]].join(".");
    assert!(
        EncryptedJwe::parse(&changed)
            .unwrap()
            .decrypt(&keys)
            .is_err(),
        "ciphertext"
    );

    let (other, _) = realm_key();
    assert!(
        EncryptedJwe::parse(&compact)
            .unwrap()
            .decrypt(&[other])
            .is_err(),
        "another key"
    );
}

#[test]
fn compression_critical_headers_and_other_shapes_are_refused() {
    let header = |members: &str| base64url(members.as_bytes());
    let rest = "a.b.c.d";
    for members in [
        r#"{"alg":"RSA-OAEP","enc":"A128GCM","zip":"DEF"}"#,
        r#"{"alg":"RSA-OAEP","enc":"A128GCM","crit":["exp"]}"#,
        r#"{"alg":"RSA1_5","enc":"A128GCM"}"#,
        r#"{"alg":"dir","enc":"A128GCM"}"#,
    ] {
        assert!(
            EncryptedJwe::parse(&format!("{}.{rest}", header(members))).is_err(),
            "{members}"
        );
    }
    assert!(EncryptedJwe::parse("a.b.c").is_err());
    assert!(!is_jwe("a.b.c"));
}
