use kc_model::{ClaimPath, ClaimType};
use serde_json::{Map, Value};

pub type Claims = Map<String, Value>;

/// `claims` with `value` at `path`. A multivalued claim merges into the values already there,
/// without duplicates; anything else replaces them.
pub fn with_claim(claims: Claims, path: &ClaimPath, value: Value, multivalued: bool) -> Claims {
    insert(claims, path.segments(), value, multivalued)
}

fn insert(claims: Claims, path: &[String], value: Value, multivalued: bool) -> Claims {
    match path {
        [] => claims,
        [last] => {
            let merged = match claims.get(last) {
                Some(existing) if multivalued => merge(existing.clone(), value),
                _ => value,
            };
            with_entry(claims, last, merged)
        }
        [head, rest @ ..] => {
            let nested = match claims.get(head) {
                Some(Value::Object(nested)) => nested.clone(),
                _ => Map::new(),
            };
            let nested = insert(nested, rest, value, multivalued);
            with_entry(claims, head, Value::Object(nested))
        }
    }
}

fn with_entry(claims: Claims, key: &str, value: Value) -> Claims {
    claims
        .into_iter()
        .filter(|(existing, _)| existing != key)
        .chain([(key.to_owned(), value)])
        .collect()
}

fn merge(existing: Value, value: Value) -> Value {
    let values = |value: Value| match value {
        Value::Array(values) => values,
        value => vec![value],
    };
    Value::Array(
        values(value)
            .into_iter()
            .fold(values(existing), |merged, value| {
                if merged.contains(&value) {
                    merged
                } else {
                    merged.into_iter().chain([value]).collect()
                }
            }),
    )
}

/// `value` as `claim_type`, or `None` when it does not convert.
pub fn coerce(value: Value, claim_type: ClaimType) -> Option<Value> {
    match (claim_type, value) {
        (_, Value::Null) => None,
        (ClaimType::String, Value::String(s)) => Some(Value::String(s)),
        (ClaimType::String, other) => Some(Value::String(other.to_string())),
        (ClaimType::Long, Value::String(s)) => s.trim().parse::<i64>().ok().map(Value::from),
        (ClaimType::Long, Value::Number(n)) => n.as_i64().map(Value::from),
        (ClaimType::Int, Value::String(s)) => s.trim().parse::<i32>().ok().map(Value::from),
        (ClaimType::Int, Value::Number(n)) => n
            .as_i64()
            .and_then(|n| i32::try_from(n).ok())
            .map(Value::from),
        (ClaimType::Boolean, Value::Bool(b)) => Some(Value::Bool(b)),
        (ClaimType::Boolean, Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "true" => Some(Value::Bool(true)),
            "false" => Some(Value::Bool(false)),
            _ => None,
        },
        (ClaimType::Json, Value::String(s)) => serde_json::from_str(&s).ok(),
        (ClaimType::Json, other) => Some(other),
        _ => None,
    }
}

/// The claim value for `values`: an array when multivalued, else the first value.
pub fn claim_value(
    values: impl IntoIterator<Item = Value>,
    claim_type: ClaimType,
    multivalued: bool,
) -> Option<Value> {
    let converted = values
        .into_iter()
        .filter_map(|value| coerce(value, claim_type));
    if multivalued {
        let all: Vec<Value> = converted.collect();
        (!all.is_empty()).then_some(Value::Array(all))
    } else {
        converted.into_iter().next()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn path(raw: &str) -> ClaimPath {
        raw.parse().unwrap()
    }

    #[test]
    fn nested_claims_are_created_and_merged() {
        let claims = with_claim(
            Claims::new(),
            &path("realm_access.roles"),
            json!(["a"]),
            true,
        );
        let claims = with_claim(claims, &path("realm_access.roles"), json!(["a", "b"]), true);
        let claims = with_claim(claims, &path("realm_access.other"), json!(1), false);
        assert_eq!(
            Value::Object(claims),
            json!({ "realm_access": { "roles": ["a", "b"], "other": 1 } })
        );
    }

    #[test]
    fn merged_values_are_added_once() {
        let claims = with_claim(Claims::new(), &path("groups"), json!(["a"]), true);
        let claims = with_claim(claims, &path("groups"), json!(["b", "b", "a"]), true);
        assert_eq!(Value::Object(claims), json!({ "groups": ["a", "b"] }));
    }

    #[test]
    fn single_valued_claims_are_replaced() {
        let claims = with_claim(Claims::new(), &path("name"), json!("a"), false);
        let claims = with_claim(claims, &path("name"), json!("b"), false);
        assert_eq!(Value::Object(claims), json!({ "name": "b" }));
    }

    #[test]
    fn values_convert_to_claim_types() {
        assert_eq!(coerce(json!("42"), ClaimType::Long), Some(json!(42)));
        assert_eq!(coerce(json!("x"), ClaimType::Long), None);
        assert_eq!(coerce(json!("TRUE"), ClaimType::Boolean), Some(json!(true)));
        assert_eq!(coerce(json!(true), ClaimType::String), Some(json!("true")));
        assert_eq!(
            coerce(json!(r#"{"a":1}"#), ClaimType::Json),
            Some(json!({ "a": 1 }))
        );
        assert_eq!(coerce(json!(3_000_000_000_i64), ClaimType::Int), None);
        assert_eq!(
            claim_value([json!("1"), json!("x"), json!("2")], ClaimType::Long, true),
            Some(json!([1, 2]))
        );
        assert_eq!(
            claim_value([json!("x"), json!("2")], ClaimType::Long, false),
            Some(json!(2))
        );
    }
}
