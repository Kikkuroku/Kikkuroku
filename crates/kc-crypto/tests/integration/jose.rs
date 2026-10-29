use chrono::{TimeZone, Utc};
use kc_crypto::x509::CertificateChain;
use kc_crypto::{
    CryptoErrorKind, JwsHeader, KeyRing, SigningKey, UnverifiedJws, VerificationKey, base64url,
    generate_key, sign,
};
use kc_model::{
    KeyAlgorithm, KeyStatus, RealmContext, RealmId, RealmKey, RealmKeyId, TenantContext, TenantId,
    X509Certificate,
};

const ALL: [KeyAlgorithm; 13] = [
    KeyAlgorithm::Rs256,
    KeyAlgorithm::Rs384,
    KeyAlgorithm::Rs512,
    KeyAlgorithm::Ps256,
    KeyAlgorithm::Ps384,
    KeyAlgorithm::Ps512,
    KeyAlgorithm::Es256,
    KeyAlgorithm::Es384,
    KeyAlgorithm::Es512,
    KeyAlgorithm::EdDsa,
    KeyAlgorithm::Hs256,
    KeyAlgorithm::Hs384,
    KeyAlgorithm::Hs512,
];

fn realm() -> RealmContext {
    TenantContext::new(TenantId::generate()).realm(RealmId::generate())
}

fn key(algorithm: KeyAlgorithm) -> RealmKey {
    let created_at = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    generate_key(RealmKeyId::generate(), realm(), algorithm, created_at).unwrap()
}

#[test]
fn every_algorithm_signs_and_verifies() {
    for algorithm in ALL {
        let stored = key(algorithm);
        let signer = SigningKey::load(&stored).unwrap();
        let token = sign(
            &JwsHeader::for_key(&signer).with_typ("JWT"),
            b"{\"sub\":\"alice\"}",
            &signer,
        )
        .unwrap();

        let parsed = UnverifiedJws::parse(&token).unwrap();
        assert_eq!(parsed.header().kid.as_deref(), Some(stored.kid.as_str()));
        assert_eq!(
            parsed.clone().verify(&signer).unwrap(),
            b"{\"sub\":\"alice\"}",
            "{algorithm:?}"
        );
        if let Some(jwk) = signer.public_jwk() {
            assert_eq!(jwk.thumbprint(), stored.kid, "{algorithm:?}");
            assert_eq!(
                parsed.verify(&jwk).unwrap(),
                b"{\"sub\":\"alice\"}",
                "{algorithm:?}"
            );
        } else {
            assert!(algorithm.is_symmetric());
        }
    }
}

#[test]
fn tampered_tokens_are_rejected() {
    let signer = SigningKey::load(&key(KeyAlgorithm::Es256)).unwrap();
    let token = sign(&JwsHeader::for_key(&signer), b"payload", &signer).unwrap();
    let (input, _) = token.rsplit_once('.').unwrap();
    let forged = format!("{input}.{}", base64url(&[0; 64]));
    let err = UnverifiedJws::parse(&forged)
        .unwrap()
        .verify(&signer)
        .unwrap_err();
    assert_eq!(err.kind(), CryptoErrorKind::InvalidSignature);
    let swapped = token.replacen(input.split('.').nth(1).unwrap(), &base64url(b"other"), 1);
    assert!(
        UnverifiedJws::parse(&swapped)
            .unwrap()
            .verify(&signer)
            .is_err()
    );
}

#[test]
fn algorithm_confusion_is_rejected() {
    let rsa = SigningKey::load(&key(KeyAlgorithm::Rs256)).unwrap();
    let public = rsa.public_jwk().unwrap();
    let header = base64url(br#"{"alg":"HS256"}"#);
    let signature = base64url(b"whatever");
    let token = format!("{header}.{}.{signature}", base64url(b"payload"));
    let parsed = UnverifiedJws::parse(&token).unwrap();
    assert_eq!(
        parsed.clone().verify(&public).unwrap_err().kind(),
        CryptoErrorKind::AlgorithmMismatch
    );
    assert_eq!(
        parsed.verify(&rsa).unwrap_err().kind(),
        CryptoErrorKind::AlgorithmMismatch
    );
    assert_eq!(
        public
            .verify_signature(KeyAlgorithm::Rs384, b"m", b"s")
            .unwrap_err()
            .kind(),
        CryptoErrorKind::AlgorithmMismatch
    );
}

#[test]
fn unsigned_and_extended_tokens_are_rejected() {
    let none = format!(
        "{}.{}.",
        base64url(br#"{"alg":"none"}"#),
        base64url(b"payload")
    );
    assert_eq!(
        UnverifiedJws::parse(&none).unwrap_err().kind(),
        CryptoErrorKind::Malformed
    );
    let crit = format!(
        "{}.{}.c2ln",
        base64url(br#"{"alg":"RS256","crit":["exp"]}"#),
        base64url(b"p")
    );
    assert_eq!(
        UnverifiedJws::parse(&crit).unwrap_err().kind(),
        CryptoErrorKind::Malformed
    );
    assert!(UnverifiedJws::parse("a.b").is_err());
}

#[test]
fn embedded_keys_carry_no_private_material() {
    let signer = SigningKey::load(&key(KeyAlgorithm::Es256)).unwrap();
    let jwk = signer.public_jwk().unwrap();
    let header = JwsHeader::for_key(&signer).with_jwk(jwk.clone());
    let token = sign(&header, b"p", &signer).unwrap();
    let parsed = UnverifiedJws::parse(&token).unwrap();
    assert_eq!(parsed.header().jwk.as_ref(), Some(&jwk));
    assert!(parsed.verify(&jwk).is_ok());

    let private = format!(
        "{}.{}.c2ln",
        base64url(
            br#"{"alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"eA","y":"eQ","d":"ZA"}}"#
        ),
        base64url(b"p")
    );
    assert_eq!(
        UnverifiedJws::parse(&private).unwrap_err().kind(),
        CryptoErrorKind::Malformed
    );
}

#[test]
fn key_ring_picks_signers_and_publishes_public_keys() {
    let newest = key(KeyAlgorithm::Rs256).with_priority(100);
    let older = key(KeyAlgorithm::Rs256).with_priority(50);
    let rotated_out = key(KeyAlgorithm::Rs256)
        .with_priority(200)
        .with_status(KeyStatus::Passive);
    let disabled = key(KeyAlgorithm::Es256).with_status(KeyStatus::Disabled);
    let hmac = key(KeyAlgorithm::Hs512);
    let stored = [
        rotated_out.clone(),
        newest.clone(),
        older.clone(),
        hmac.clone(),
        disabled.clone(),
    ];
    let ring = KeyRing::load(&stored).unwrap();

    assert_eq!(
        ring.signer(KeyAlgorithm::Rs256).map(SigningKey::kid),
        Some(newest.kid.as_str())
    );
    assert_eq!(
        ring.signer(KeyAlgorithm::Hs512).map(SigningKey::kid),
        Some(hmac.kid.as_str())
    );
    assert!(ring.signer(KeyAlgorithm::Es256).is_none());
    assert!(ring.verifier(&rotated_out.kid).is_some());
    assert!(ring.verifier(&disabled.kid).is_none());

    let published: Vec<String> = ring.jwks().keys.into_iter().filter_map(|k| k.kid).collect();
    assert_eq!(published, [rotated_out.kid, newest.kid, older.kid]);
}

#[test]
fn asymmetric_keys_carry_a_self_signed_certificate_of_their_key() {
    let issued_at = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    let expiry = Utc.with_ymd_and_hms(2036, 1, 1, 0, 0, 0).unwrap();
    for algorithm in ALL {
        let stored = key(algorithm);
        let signer = SigningKey::load(&stored).unwrap();
        let Some(certificate) = signer.certificate() else {
            assert!(algorithm.is_symmetric(), "{algorithm:?}");
            assert_eq!(stored.certificate, None);
            continue;
        };
        assert_eq!(
            certificate.subject().common_name(),
            Some(stored.kid.as_str())
        );
        assert_eq!(certificate.issuer(), certificate.subject());
        assert_eq!(
            (
                certificate.validity().not_before(),
                certificate.validity().not_after()
            ),
            (issued_at, expiry)
        );
        assert_eq!(certificate.public_jwk().unwrap().thumbprint(), stored.kid);
        let jwk = signer.public_jwk().unwrap();
        assert_eq!(
            jwk.x5c.as_ref().map(CertificateChain::leaf),
            Some(certificate),
            "{algorithm:?}"
        );
    }
}

#[test]
fn certificates_of_other_keys_are_refused() {
    let stored = key(KeyAlgorithm::Rs256);
    let swapped = RealmKey {
        certificate: key(KeyAlgorithm::Rs256).certificate,
        ..stored.clone()
    };
    let garbled = stored.with_certificate(X509Certificate::new("bm90IGEgY2VydGlmaWNhdGU="));
    for key in [swapped, garbled] {
        assert_eq!(
            SigningKey::load(&key).unwrap_err().kind(),
            CryptoErrorKind::InvalidKey
        );
    }
}

const IMPORTED_KID: &str = "APPLEKEY01";
const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";
const PEM_LINE: usize = 64;
const PAYLOAD: &[u8] = b"{\"sub\":\"realm\"}";

/// `der` as a PEM private key with lines of 64 characters.
fn pem(der: &[u8]) -> String {
    let base64 = data_encoding::BASE64.encode(der);
    let lines = base64
        .as_bytes()
        .chunks(PEM_LINE)
        .map(|line| String::from_utf8_lossy(line).into_owned());
    [PEM_BEGIN.to_owned()]
        .into_iter()
        .chain(lines)
        .chain([PEM_END.to_owned()])
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn imported_pem_keys_sign_under_their_own_id() {
    let stored = key(KeyAlgorithm::Es256);
    let kc_model::KeyMaterial::Pkcs8(der) = &stored.material else {
        panic!("EC keys are PKCS #8")
    };
    let der = kc_crypto::from_base64url(der.expose()).unwrap();
    let imported = SigningKey::imported(
        IMPORTED_KID,
        KeyAlgorithm::Es256,
        &kc_crypto::pkcs8_from_pem(&pem(&der)).unwrap(),
    )
    .unwrap();
    let token = sign(&JwsHeader::for_key(&imported), PAYLOAD, &imported).unwrap();
    let parsed = UnverifiedJws::parse(&token).unwrap();
    assert_eq!(parsed.header().kid.as_deref(), Some(IMPORTED_KID));
    assert_eq!(
        parsed.verify(&SigningKey::load(&stored).unwrap()).unwrap(),
        PAYLOAD
    );
    assert!(kc_crypto::pkcs8_from_pem(PEM_BEGIN).is_err());
    assert!(SigningKey::imported(IMPORTED_KID, KeyAlgorithm::Hs256, &der).is_err());
}
