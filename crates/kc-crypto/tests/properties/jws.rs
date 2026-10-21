use std::sync::LazyLock;

use chrono::{TimeZone, Utc};
use kc_crypto::{
    CryptoErrorKind, JwsHeader, SigningKey, UnverifiedJws, base64url, from_base64url, generate_key,
    sign,
};
use kc_model::{KeyAlgorithm, RealmId, RealmKeyId, TenantContext, TenantId};
use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;
use serde_json::{Value, json};

static KEYS: LazyLock<Vec<SigningKey>> = LazyLock::new(|| {
    let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
    let created_at = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    [
        KeyAlgorithm::EdDsa,
        KeyAlgorithm::Es256,
        KeyAlgorithm::Hs256,
    ]
    .into_iter()
    .map(|algorithm| {
        let key = generate_key(RealmKeyId::generate(), realm, algorithm, created_at).unwrap();
        SigningKey::load(&key).unwrap()
    })
    .collect()
});

fn key() -> impl Strategy<Value = &'static SigningKey> {
    (0..KEYS.len()).prop_map(|index| &KEYS[index])
}

fn header_json() -> impl Strategy<Value = Value> {
    let alg = prop_oneof![
        Just(json!("RS256")),
        Just(json!("EdDSA")),
        Just(json!("HS256")),
        Just(json!("none")),
        any::<String>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
    ];
    let object = (
        alg,
        option::of(any::<String>()),
        option::of("[A-Za-z+]{0,8}"),
        any::<bool>(),
    )
        .prop_map(|(alg, kid, typ, critical)| {
            let members = [
                ("alg", Some(alg)),
                ("kid", kid.map(Value::from)),
                ("typ", typ.map(Value::from)),
                ("crit", critical.then(|| json!(["exp"]))),
            ];
            Value::Object(
                members
                    .into_iter()
                    .filter_map(|(name, value)| value.map(|value| (name.to_owned(), value)))
                    .collect(),
            )
        });
    prop_oneof![
        4 => object,
        1 => any::<String>().prop_map(Value::from),
        1 => Just(json!([])),
    ]
}

fn compact(parts: &[&[u8]]) -> String {
    parts
        .iter()
        .map(|part| base64url(part))
        .collect::<Vec<_>>()
        .join(".")
}

proptest! {
    #[test]
    fn parse_never_panics(raw in prop_oneof![
        any::<String>(),
        "[A-Za-z0-9_.-]{0,64}",
        vec("[A-Za-z0-9_-]{0,12}", 0..5).prop_map(|parts| parts.join(".")),
    ]) {
        let _ = UnverifiedJws::parse(&raw);
    }

    #[test]
    fn only_well_formed_headers_parse(
        header in header_json(),
        payload in vec(any::<u8>(), 0..64),
        signature in vec(any::<u8>(), 0..64),
    ) {
        let header_bytes = serde_json::to_vec(&header).unwrap();
        let parsed = UnverifiedJws::parse(&compact(&[&header_bytes, &payload, &signature]));
        let expected: Option<JwsHeader> = header
            .get("crit")
            .is_none()
            .then(|| serde_json::from_value(header.clone()).ok())
            .flatten();
        match (parsed, expected) {
            (Ok(jws), Some(expected)) => {
                prop_assert_eq!(jws.header(), &expected);
                prop_assert_eq!(jws.untrusted_payload(), payload.as_slice());
            }
            (Err(err), None) => prop_assert_eq!(err.kind(), CryptoErrorKind::Malformed),
            (parsed, expected) => prop_assert!(false, "{parsed:?} for expected {expected:?}"),
        }
    }

    #[test]
    fn other_part_counts_are_rejected(parts in vec(vec(any::<u8>(), 0..8), 0..7)) {
        prop_assume!(parts.len() != 3);
        let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let err = UnverifiedJws::parse(&compact(&slices)).unwrap_err();
        prop_assert_eq!(err.kind(), CryptoErrorKind::Malformed);
    }

    #[test]
    fn signed_payloads_verify(key in key(), payload in vec(any::<u8>(), 0..256), typ in "[A-Za-z+]{0,8}") {
        let header = JwsHeader::for_key(key).with_typ(typ);
        let token = sign(&header, &payload, key).unwrap();
        let jws = UnverifiedJws::parse(&token).unwrap();
        prop_assert_eq!(jws.header(), &header);
        prop_assert_eq!(jws.verify(key).unwrap(), payload);
    }

    #[test]
    fn tampered_payloads_do_not_verify(
        key in key(),
        payload in vec(any::<u8>(), 1..64),
        flip in any::<prop::sample::Index>(),
        mask in 1_u8..,
    ) {
        let token = sign(&JwsHeader::for_key(key), &payload, key).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        let tampered_payload: Vec<u8> = payload
            .iter()
            .enumerate()
            .map(|(i, byte)| if i == flip.index(payload.len()) { byte ^ mask } else { *byte })
            .collect();
        let tampered = [parts[0].to_owned(), base64url(&tampered_payload), parts[2].to_owned()].join(".");
        let err = UnverifiedJws::parse(&tampered).unwrap().verify(key).unwrap_err();
        prop_assert_eq!(err.kind(), CryptoErrorKind::InvalidSignature);
        prop_assert_eq!(from_base64url(parts[1]).unwrap(), payload);
    }

    #[test]
    fn keys_verify_only_their_own_algorithm(payload in vec(any::<u8>(), 0..32), signer in key(), verifier in key()) {
        let token = sign(&JwsHeader::for_key(signer), &payload, signer).unwrap();
        let verified = UnverifiedJws::parse(&token).unwrap().verify(verifier);
        prop_assert_eq!(verified.is_ok(), signer.kid() == verifier.kid());
    }
}
