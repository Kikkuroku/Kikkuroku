use kc_crypto::{Jwk, base64url};
use proptest::collection::vec;
use proptest::prelude::*;
use serde_json::{Value, json};

type Member = (String, Value);

/// The one `x5` member with a meaning here: it must hold certificates.
const X5C: &str = "x5c";

fn encoded(max: usize) -> impl Strategy<Value = Value> {
    vec(any::<u8>(), 1..max).prop_map(|bytes| Value::from(base64url(&bytes)))
}

fn required_members() -> impl Strategy<Value = Vec<Member>> {
    let member = |name: &str, value: Value| (name.to_owned(), value);
    prop_oneof![
        (encoded(64), encoded(4)).prop_map(move |(n, e)| vec![
            member("kty", json!("RSA")),
            member("n", n),
            member("e", e)
        ]),
        (
            prop_oneof![Just("P-256"), Just("P-384"), Just("P-521")],
            encoded(66),
            encoded(66)
        )
            .prop_map(move |(crv, x, y)| vec![
                member("kty", json!("EC")),
                member("crv", json!(crv)),
                member("x", x),
                member("y", y),
            ]),
        encoded(32).prop_map(move |x| vec![
            member("kty", json!("OKP")),
            member("crv", json!("Ed25519")),
            member("x", x),
        ]),
    ]
}

fn optional_members() -> impl Strategy<Value = Vec<Member>> {
    let optional = prop_oneof![
        any::<String>().prop_map(|kid| ("kid".to_owned(), Value::from(kid))),
        prop_oneof![Just("RS256"), Just("ES256"), Just("EdDSA")]
            .prop_map(|alg| ("alg".to_owned(), Value::from(alg))),
        Just(("use".to_owned(), json!("sig"))),
        ("x5[a-z]{1,3}", any::<String>())
            .prop_filter("x5c holds certificates", |(name, _)| name != X5C)
            .prop_map(|(name, value)| (name, Value::from(value))),
    ];
    vec(optional, 0..4).prop_map(|members| {
        members
            .into_iter()
            .fold(Vec::<Member>::new(), |unique, (name, value)| {
                if unique.iter().any(|(existing, _)| *existing == name) {
                    unique
                } else {
                    unique.into_iter().chain([(name, value)]).collect()
                }
            })
    })
}

/// A JSON object with its members in exactly this order.
fn object(members: &[Member]) -> String {
    let members: Vec<String> = members
        .iter()
        .map(|(name, value)| format!("{}:{value}", Value::from(name.as_str())))
        .collect();
    format!("{{{}}}", members.join(","))
}

fn thumbprint(members: &[Member]) -> String {
    serde_json::from_str::<Jwk>(&object(members))
        .unwrap()
        .thumbprint()
}

proptest! {
    #[test]
    fn thumbprints_ignore_member_order_and_optional_members(
        (required, shuffled) in (required_members(), optional_members()).prop_flat_map(|(required, optional)| {
            let all: Vec<Member> = required.iter().cloned().chain(optional).collect();
            (Just(required), Just(all).prop_shuffle())
        }),
    ) {
        prop_assert_eq!(thumbprint(&shuffled), thumbprint(&required));
        let reparsed: Jwk = serde_json::from_str(&serde_json::to_string(
            &serde_json::from_str::<Jwk>(&object(&shuffled)).unwrap(),
        ).unwrap()).unwrap();
        prop_assert_eq!(reparsed.thumbprint(), thumbprint(&required));
    }

    #[test]
    fn thumbprints_depend_on_the_key(required in required_members(), replacement in encoded(16)) {
        let changed: Vec<Member> = required
            .iter()
            .map(|(name, value)| match name.as_str() {
                "n" | "x" => (name.clone(), replacement.clone()),
                _ => (name.clone(), value.clone()),
            })
            .collect();
        prop_assume!(changed != required);
        prop_assert_ne!(thumbprint(&changed), thumbprint(&required));
    }
}
