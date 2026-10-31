//! Small, named steps for reshaping JSON between Keycloak's and the native representations.

use serde_json::{Map, Value};

/// JSON's `null`, for members and elements that are missing.
static NULL: Value = Value::Null;

/// The member `name` of a JSON object; `null` when it has none, or for anything else.
pub(crate) fn member<'a>(value: &'a Value, name: &str) -> &'a Value {
    value.get(name).unwrap_or(&NULL)
}

/// The element `index` of a JSON array; `null` when it has none, or for anything else.
pub(crate) fn element(value: &Value, index: usize) -> &Value {
    value.get(index).unwrap_or(&NULL)
}

/// The elements of a JSON array; nothing for anything else.
pub(crate) fn elements(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

/// The members of a JSON object; none for anything else.
pub(crate) fn members(value: &Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

/// `members`, taking the object apart.
pub(crate) fn into_members(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(members) => members,
        _ => Map::new(),
    }
}

/// A JSON string as text.
pub(crate) fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

/// Any JSON value as text: strings as they are, everything else serialized.
pub(crate) fn as_text(value: &Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}

/// The string elements of a JSON array.
pub(crate) fn strings(value: &Value) -> Vec<String> {
    elements(value)
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

/// `members` with every value turned into text.
pub(crate) fn stringified(members: Map<String, Value>) -> Map<String, Value> {
    members
        .into_iter()
        .map(|(name, value)| (name, Value::from(as_text(&value))))
        .collect()
}

/// Only the members named in `names`.
pub(crate) fn only(members: Map<String, Value>, names: &[&str]) -> Map<String, Value> {
    members
        .into_iter()
        .filter(|(name, _)| names.contains(&name.as_str()))
        .collect()
}

/// All members except those named in `names`.
pub(crate) fn without(members: Map<String, Value>, names: &[&str]) -> Map<String, Value> {
    members
        .into_iter()
        .filter(|(name, _)| !names.contains(&name.as_str()))
        .collect()
}

/// `members` with names renamed by the `(from, to)` pairs of `renames`.
pub(crate) fn renamed(members: Map<String, Value>, renames: &[(&str, &str)]) -> Map<String, Value> {
    members
        .into_iter()
        .map(|(name, value)| {
            let name = renames
                .iter()
                .find(|(from, _)| *from == name)
                .map_or(name, |(_, to)| (*to).to_owned());
            (name, value)
        })
        .collect()
}

/// `object` with each named member replaced by its value, when it has one (later members of a
/// collected map win).
pub(crate) fn with_members<'a>(
    object: Value,
    updates: impl IntoIterator<Item = (&'a str, Option<Value>)>,
) -> Value {
    let updates: Map<String, Value> = present(updates)
        .map(|(name, value)| (name.to_owned(), value))
        .collect();
    Value::Object(into_members(object).into_iter().chain(updates).collect())
}

/// The pairs that have a value.
pub(crate) fn present<'a, T>(
    pairs: impl IntoIterator<Item = (&'a str, Option<T>)>,
) -> impl Iterator<Item = (&'a str, T)> {
    pairs
        .into_iter()
        .filter_map(|(name, value)| value.map(|value| (name, value)))
}

/// The second element of the first pair whose first element is `key`.
pub(crate) fn translated<'a>(pairs: &[(&'a str, &'a str)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(from, _)| *from == key)
        .map(|(_, to)| *to)
}

/// The pairs of `pairs` turned around.
pub(crate) fn reversed<'a>(pairs: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    pairs.iter().map(|(from, to)| (*to, *from)).collect()
}
