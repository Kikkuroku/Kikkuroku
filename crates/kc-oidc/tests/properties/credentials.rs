use data_encoding::BASE64;
use kc_crypto::base64url;
use kc_model::ClientIdentifier;
use kc_oidc::client_auth::ClientCredentials;
use kc_oidc::vocabulary::{JWT_BEARER_ASSERTION, param};
use kc_oidc::{Params, Reason};
use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;
use url::form_urlencoded::byte_serialize;

const CLIENT_ID: &str = "[!-~]{1,12}";

fn form_encoded(raw: &str) -> String {
    byte_serialize(raw.as_bytes()).collect()
}

fn basic(scheme: &str, client_id: &str, secret: &str) -> String {
    let credentials = format!("{}:{}", form_encoded(client_id), form_encoded(secret));
    format!("{scheme} {}", BASE64.encode(credentials.as_bytes()))
}

fn scheme() -> impl Strategy<Value = String> {
    prop_oneof![Just("Basic"), Just("basic"), Just("BASIC"), Just("Bearer")].prop_map(str::to_owned)
}

fn authorization() -> impl Strategy<Value = Option<String>> {
    option::of(prop_oneof![
        (scheme(), CLIENT_ID, any::<String>())
            .prop_map(|(scheme, id, secret)| basic(&scheme, &id, &secret)),
        (scheme(), vec(any::<u8>(), 0..32))
            .prop_map(|(scheme, bytes)| format!("{scheme} {}", BASE64.encode(&bytes))),
        (scheme(), any::<String>()).prop_map(|(scheme, rest)| format!("{scheme} {rest}")),
        any::<String>(),
    ])
}

fn assertion() -> impl Strategy<Value = String> {
    prop_oneof![
        CLIENT_ID.prop_map(|subject| {
            let header = base64url(br#"{"alg":"RS256"}"#);
            let payload = base64url(serde_json::json!({ "sub": subject }).to_string().as_bytes());
            format!("{header}.{payload}.c2ln")
        }),
        any::<String>(),
    ]
}

fn params() -> impl Strategy<Value = Params> {
    (
        option::of(prop_oneof![CLIENT_ID, any::<String>()]),
        option::of(any::<String>()),
        option::of(assertion()),
        option::of(prop_oneof![
            Just(JWT_BEARER_ASSERTION.to_owned()),
            any::<String>()
        ]),
    )
        .prop_map(|(client_id, secret, assertion, assertion_type)| {
            let pairs = [
                (param::CLIENT_ID, client_id),
                (param::CLIENT_SECRET, secret),
                (param::CLIENT_ASSERTION, assertion),
                (param::CLIENT_ASSERTION_TYPE, assertion_type),
            ];
            Params::parse(
                pairs
                    .into_iter()
                    .filter_map(|(name, value)| value.map(|value| (name.to_owned(), value))),
            )
            .unwrap()
        })
}

proptest! {
    #[test]
    fn extraction_is_consistent(authorization in authorization(), params in params()) {
        let extracted = ClientCredentials::extract(authorization.as_deref(), &params);
        let methods = [
            authorization.is_some(),
            params.get(param::CLIENT_SECRET).is_some(),
            params.get(param::CLIENT_ASSERTION).is_some(),
        ];
        let Ok(credentials) = extracted else { return Ok(()) };
        prop_assert!(methods.iter().filter(|used| **used).count() <= 1);
        if let Some(client_id) = params.get(param::CLIENT_ID) {
            prop_assert_eq!(Some(credentials.client_id().clone()), ClientIdentifier::parse(client_id).ok());
        }
        let expected_secret = authorization.is_some() || params.get(param::CLIENT_SECRET).is_some();
        match credentials {
            ClientCredentials::Secret { .. } => prop_assert!(expected_secret),
            ClientCredentials::Assertion { assertion, .. } => {
                prop_assert_eq!(Some(assertion.as_str()), params.get(param::CLIENT_ASSERTION));
                prop_assert_eq!(params.get(param::CLIENT_ASSERTION_TYPE), Some(JWT_BEARER_ASSERTION));
            }
            ClientCredentials::Identifier(_) => prop_assert!(methods.iter().all(|used| !used)),
        }
    }

    #[test]
    fn several_methods_are_rejected(
        client_id in CLIENT_ID,
        secret in "[a-z]{1,8}",
        assertion in assertion().prop_filter("absent", |assertion| !assertion.is_empty()),
        use_basic in any::<bool>(),
    ) {
        let header = use_basic.then(|| basic("Basic", &client_id, &secret));
        let pairs = [
            (param::CLIENT_SECRET.to_owned(), secret.clone()),
            (param::CLIENT_ASSERTION.to_owned(), assertion),
            (param::CLIENT_ASSERTION_TYPE.to_owned(), JWT_BEARER_ASSERTION.to_owned()),
        ];
        let params = Params::parse(pairs).unwrap();
        let err = ClientCredentials::extract(header.as_deref(), &params).unwrap_err();
        prop_assert_eq!(err.reason(), &Reason::MultipleClientAuthentications);
    }

    #[test]
    fn basic_credentials_round_trip(
        scheme in prop_oneof![Just("Basic"), Just("basic"), Just("BASIC")],
        client_id in CLIENT_ID,
        secret in any::<String>(),
    ) {
        let header = basic(scheme, &client_id, &secret);
        let credentials = ClientCredentials::extract(Some(&header), &Params::default()).unwrap();
        let ClientCredentials::Secret { client_id: extracted, secret: extracted_secret } = credentials else {
            return Err(TestCaseError::fail("secret credentials expected"));
        };
        prop_assert_eq!(extracted.as_str(), client_id.as_str());
        prop_assert_eq!(extracted_secret.expose(), secret.as_str());
    }
}
