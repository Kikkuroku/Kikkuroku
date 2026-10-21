use kc_model::{ClaimPath, ClaimType};
use kc_oidc::{Claims, claim_value, coerce, with_claim};
use proptest::collection::{btree_map, vec};
use proptest::prelude::*;
use serde_json::{Value, json};

const CLAIM_TYPES: [ClaimType; 5] = [
    ClaimType::String,
    ClaimType::Long,
    ClaimType::Int,
    ClaimType::Boolean,
    ClaimType::Json,
];

fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        (-4_000_i32..4_000).prop_map(|quarters| Value::from(f64::from(quarters) / 4.0)),
        prop_oneof![
            "[a-c]{0,3}",
            " ?-?[0-9]{1,12} ?",
            "(?i)true|false",
            any::<String>()
        ]
        .prop_map(Value::from),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            vec(inner.clone(), 0..4).prop_map(Value::Array),
            btree_map("[a-c]", inner, 0..3)
                .prop_map(|map| Value::Object(map.into_iter().collect())),
        ]
    })
}

fn claims() -> impl Strategy<Value = Claims> {
    btree_map("[a-c]", json_value(), 0..4).prop_map(|map| map.into_iter().collect())
}

fn path() -> impl Strategy<Value = (Vec<String>, ClaimPath)> {
    vec("[a-c]", 1..4).prop_map(|segments| {
        let path = ClaimPath::parse(&segments.join(".")).unwrap();
        (segments, path)
    })
}

fn claim_type() -> impl Strategy<Value = ClaimType> {
    prop::sample::select(CLAIM_TYPES.as_slice())
}

fn lookup<'a>(claims: &'a Claims, segments: &[String]) -> Option<&'a Value> {
    match segments {
        [] => None,
        [last] => claims.get(last),
        [head, rest @ ..] => match claims.get(head) {
            Some(Value::Object(nested)) => lookup(nested, rest),
            _ => None,
        },
    }
}

/// Every member of every object along `segments` that is not on the path is unchanged.
fn siblings_kept(before: &Claims, after: &Claims, segments: &[String]) -> bool {
    match segments {
        [] => true,
        [head, rest @ ..] => {
            let others_kept = before
                .iter()
                .filter(|(name, _)| *name != head)
                .all(|(name, value)| after.get(name) == Some(value));
            let nested_kept = match (before.get(head), after.get(head)) {
                (Some(Value::Object(before)), Some(Value::Object(after))) => {
                    siblings_kept(before, after, rest)
                }
                _ => true,
            };
            others_kept && nested_kept
        }
    }
}

fn as_values(value: &Value) -> Vec<Value> {
    match value {
        Value::Array(values) => values.clone(),
        value => vec![value.clone()],
    }
}

proptest! {
    #[test]
    fn written_claims_are_readable_and_leave_others_alone(
        claims in claims(),
        (segments, path) in path(),
        value in json_value(),
    ) {
        let written = with_claim(claims.clone(), &path, value.clone(), false);
        prop_assert_eq!(lookup(&written, &segments), Some(&value));
        prop_assert!(siblings_kept(&claims, &written, &segments));
    }

    #[test]
    fn single_valued_writes_replace(
        claims in claims(),
        (_, path) in path(),
        first in json_value(),
        second in json_value(),
    ) {
        let twice = with_claim(with_claim(claims.clone(), &path, first, false), &path, second.clone(), false);
        prop_assert_eq!(twice, with_claim(claims, &path, second, false));
    }

    #[test]
    fn multivalued_merges_are_idempotent(
        claims in claims(),
        (_, path) in path(),
        values in vec(json_value(), 0..4),
    ) {
        let value = Value::Array(values);
        let once = with_claim(claims, &path, value.clone(), true);
        prop_assert_eq!(with_claim(once.clone(), &path, value, true), once);
    }

    #[test]
    fn multivalued_merges_append_new_values_once(
        claims in claims(),
        (segments, path) in path(),
        value in json_value(),
    ) {
        let merged = with_claim(claims.clone(), &path, value.clone(), true);
        let merged_at_path = lookup(&merged, &segments).cloned();
        match lookup(&claims, &segments) {
            None => prop_assert_eq!(merged_at_path, Some(value)),
            Some(existing) => {
                let expected = as_values(&value).into_iter().fold(as_values(existing), |values, value| {
                    if values.contains(&value) { values } else { values.into_iter().chain([value]).collect() }
                });
                prop_assert_eq!(merged_at_path, Some(Value::Array(expected)));
            }
        }
        prop_assert!(siblings_kept(&claims, &merged, &segments));
    }

    #[test]
    fn coercion_is_stable(value in json_value(), claim_type in claim_type()) {
        let coerced = coerce(value.clone(), claim_type);
        if value.is_null() {
            prop_assert_eq!(coerced.clone(), None);
        }
        if let Some(coerced) = coerced.filter(|_| claim_type != ClaimType::Json) {
            prop_assert_eq!(coerce(coerced.clone(), claim_type), Some(coerced));
        }
    }

    #[test]
    fn coercion_converts_what_it_can(value in json_value()) {
        let text = match &value {
            Value::String(text) => Some(text.trim().to_owned()),
            _ => None,
        };
        prop_assert_eq!(coerce(value.clone(), ClaimType::String).is_some(), !value.is_null());
        let long = text.as_deref().and_then(|text| text.parse::<i64>().ok()).or_else(|| value.as_i64());
        prop_assert_eq!(coerce(value.clone(), ClaimType::Long), long.map(Value::from));
        let int = long.and_then(|long| i32::try_from(long).ok());
        prop_assert_eq!(coerce(value.clone(), ClaimType::Int), int.map(Value::from));
        let boolean = text
            .map(|text| text.to_ascii_lowercase())
            .and_then(|text| text.parse::<bool>().ok())
            .or_else(|| value.as_bool());
        prop_assert_eq!(coerce(value.clone(), ClaimType::Boolean), boolean.map(Value::from));
        if !value.is_string() && !value.is_null() {
            prop_assert_eq!(coerce(value.clone(), ClaimType::Json), Some(value.clone()));
        }
        prop_assert_eq!(coerce(Value::from(value.to_string()), ClaimType::Json), Some(value));
    }

    #[test]
    fn single_claim_values_are_the_first_multivalued_one(
        values in vec(json_value(), 0..5),
        claim_type in claim_type(),
    ) {
        let single = claim_value(values.clone(), claim_type, false);
        let multi = claim_value(values, claim_type, true);
        prop_assert_eq!(single, multi.clone().and_then(|all| all.as_array().and_then(|all| all.first().cloned())));
        prop_assert!(multi.is_none_or(|all| all.as_array().is_some_and(|all| !all.is_empty())));
    }
}

#[test]
fn json_strings_parse_to_their_value() {
    assert_eq!(
        coerce(json!(r#"{"a":[1,"b"]}"#), ClaimType::Json),
        Some(json!({ "a": [1, "b"] }))
    );
}
