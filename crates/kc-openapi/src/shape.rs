//! The document shaped for client generators: unions of constants become closed enums, optional
//! members and parameters are absent rather than `null`, no `anyOf` remains, and unions tagged by
//! a member become `oneOf` of named schemas with a `discriminator`.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use crate::vocabulary::schema_keyword as keyword;

type Members = Map<String, Value>;

/// `document` shaped for client generators.
pub(crate) fn for_generators(document: Value) -> Value {
    let shaped = bottom_up(document, &|members| {
        without_any_of(absent_when_optional(closed_enum(members)))
    });
    discriminated(shaped)
}

/// `value` with `rule` applied to every object, innermost first.
fn bottom_up(value: Value, rule: &dyn Fn(Members) -> Members) -> Value {
    match value {
        Value::Object(members) => Value::Object(rule(
            members
                .into_iter()
                .map(|(name, member)| (name, bottom_up(member, rule)))
                .collect(),
        )),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| bottom_up(item, rule))
                .collect(),
        ),
        other => other,
    }
}

/// The string constant `schema` allows alone, with its description.
fn constant(schema: &Value) -> Option<(&Value, Option<&Value>)> {
    let value = schema.get(keyword::CONST).or_else(|| {
        schema
            .get(keyword::ENUM)
            .and_then(Value::as_array)
            .filter(|values| values.len() == 1)
            .and_then(|values| values.first())
    })?;
    value
        .is_string()
        .then(|| (value, schema.get(keyword::DESCRIPTION)))
}

/// The string values `schema` allows, when it is an enum of strings.
fn string_values(schema: &Value) -> Option<Vec<(&Value, Option<&Value>)>> {
    constant(schema).map(|single| vec![single]).or_else(|| {
        let values = schema.get(keyword::ENUM)?.as_array()?;
        values
            .iter()
            .all(Value::is_string)
            .then(|| values.iter().map(|value| (value, None)).collect())
    })
}

/// A `oneOf` of string constants as one closed `enum`, the constants' descriptions appended to
/// the schema's.
fn closed_enum(members: Members) -> Members {
    let Some(values) = members
        .get(keyword::ONE_OF)
        .and_then(Value::as_array)
        .and_then(|alternatives| {
            alternatives
                .iter()
                .filter(|alternative| alternative.get(keyword::PROPERTIES).is_none())
                .map(string_values)
                .collect::<Option<Vec<_>>>()
                .filter(|values| values.len() == alternatives.len())
        })
        .map(|values| values.into_iter().flatten().collect::<Vec<_>>())
    else {
        return members;
    };
    let explained: String = values
        .iter()
        .filter_map(|(value, description)| {
            let text = (*description)?.as_str()?;
            Some(
                [
                    keyword::VALUE_BULLET,
                    value.as_str()?,
                    keyword::VALUE_SEPARATOR,
                    text,
                ]
                .concat(),
            )
        })
        .collect();
    let description = members
        .get(keyword::DESCRIPTION)
        .and_then(Value::as_str)
        .map(|own| [own, keyword::PARAGRAPH].concat())
        .unwrap_or_default();
    let description = [description.as_str(), explained.trim_start()].concat();
    let enumerated: Vec<Value> = values.into_iter().map(|(value, _)| value.clone()).collect();
    members
        .into_iter()
        .filter(|(name, _)| name != keyword::ONE_OF && name != keyword::DESCRIPTION)
        .chain([
            (keyword::TYPE.to_owned(), json!(keyword::STRING)),
            (keyword::ENUM.to_owned(), Value::Array(enumerated)),
        ])
        .chain(
            (!description.is_empty())
                .then(|| (keyword::DESCRIPTION.to_owned(), Value::String(description))),
        )
        .collect()
}

/// What `schema` allows besides `null`, when it is a union of something and `null`.
fn non_null(schema: &Value) -> Option<Value> {
    let alternatives = [keyword::ANY_OF, keyword::ONE_OF]
        .iter()
        .find_map(|key| schema.get(*key))?
        .as_array()?;
    let is_null = |alternative: &Value| {
        alternative.get(keyword::TYPE).and_then(Value::as_str) == Some(keyword::NULL)
    };
    match alternatives.as_slice() {
        [first, second] if is_null(second) => Some(first.clone()),
        [first, second] if is_null(first) => Some(second.clone()),
        _ => None,
    }
}

/// Optional properties and parameters are absent rather than `null`: their unions with `null`
/// become what they allow besides it.
fn absent_when_optional(members: Members) -> Members {
    let parameter = members.contains_key(keyword::IN) && members.contains_key(keyword::SCHEMA);
    if parameter {
        let required = members.get(keyword::REQUIRED) == Some(&Value::Bool(true));
        return members
            .into_iter()
            .map(|(name, member)| match non_null(&member) {
                Some(allowed) if name == keyword::SCHEMA && !required => (name, allowed),
                _ => (name, member),
            })
            .collect();
    }
    if !matches!(members.get(keyword::PROPERTIES), Some(Value::Object(_))) {
        return members;
    }
    let required: BTreeSet<String> = members
        .get(keyword::REQUIRED)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    members
        .into_iter()
        .map(|(name, member)| match (name.as_str(), member) {
            (keyword::PROPERTIES, Value::Object(properties)) => {
                let properties = properties
                    .into_iter()
                    .map(|(property, schema)| match non_null(&schema) {
                        Some(allowed) if !required.contains(&property) => (property, allowed),
                        _ => (property, schema),
                    })
                    .collect();
                (name, Value::Object(properties))
            }
            (_, member) => (name, member),
        })
        .collect()
}

/// The `anyOf`s left are unions of exclusive alternatives, so they become `oneOf`s.
fn without_any_of(members: Members) -> Members {
    members
        .into_iter()
        .map(|(name, member)| match (name.as_str(), member) {
            (keyword::ANY_OF, Value::Array(alternatives)) => {
                (keyword::ONE_OF.to_owned(), Value::Array(alternatives))
            }
            (_, member) => (name, member),
        })
        .collect()
}

/// The member every alternative of `alternatives` requires as a string constant, with each
/// alternative's value of it.
fn tag(alternatives: &[Value]) -> Option<(String, Vec<String>)> {
    let first = alternatives.first()?;
    first
        .get(keyword::PROPERTIES)?
        .as_object()?
        .keys()
        .find_map(|candidate| {
            let values = alternatives
                .iter()
                .map(|alternative| {
                    let required = alternative
                        .get(keyword::REQUIRED)?
                        .as_array()?
                        .iter()
                        .any(|name| name.as_str() == Some(candidate));
                    let (value, _) =
                        constant(alternative.get(keyword::PROPERTIES)?.get(candidate)?)?;
                    required.then(|| value.as_str().map(str::to_owned))?
                })
                .collect::<Option<Vec<_>>>()?;
            let distinct: BTreeSet<&String> = values.iter().collect();
            (distinct.len() == values.len()).then(|| (candidate.clone(), values))
        })
}

/// `hardcoded_role` as `HardcodedRole`.
fn pascal(value: &str) -> String {
    value
        .split(keyword::WORD_SEPARATOR)
        .filter_map(|word| {
            let mut letters = word.chars();
            letters
                .next()
                .map(|first| first.to_uppercase().chain(letters).collect::<String>())
        })
        .collect()
}

/// An alternative referring to another schema next to its own members, as `allOf` of both.
fn composed(alternative: Value) -> Value {
    match alternative {
        Value::Object(members) if members.contains_key(keyword::REF) => {
            let (reference, own): (Members, Members) = members
                .into_iter()
                .partition(|(name, _)| name == keyword::REF);
            json!({ keyword::ALL_OF: [Value::Object(reference), Value::Object(own)] })
        }
        other => other,
    }
}

/// Component unions tagged by a member as `oneOf` of named schemas, one per alternative, with a
/// `discriminator` mapping the tag's values to them.
fn discriminated(document: Value) -> Value {
    within(document, keyword::COMPONENTS, &|components| {
        within(components, keyword::SCHEMAS, &|schemas| match schemas {
            Value::Object(schemas) => Value::Object(
                schemas
                    .into_iter()
                    .flat_map(|(name, schema)| split(name, schema))
                    .collect(),
            ),
            other => other,
        })
    })
}

/// `value` with its member `name` changed by `change`.
fn within(value: Value, name: &str, change: &dyn Fn(Value) -> Value) -> Value {
    match value {
        Value::Object(members) => Value::Object(
            members
                .into_iter()
                .map(|(member, inner)| {
                    let inner = if member == name { change(inner) } else { inner };
                    (member, inner)
                })
                .collect(),
        ),
        other => other,
    }
}

/// The schema `name`, and the schemas of its alternatives when it is a tagged union.
fn split(name: String, schema: Value) -> Vec<(String, Value)> {
    let alternatives = schema
        .get(keyword::ONE_OF)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let Some((member, values)) = tag(&alternatives) else {
        return vec![(name, schema)];
    };
    let variants: Vec<(String, Value)> = values
        .iter()
        .zip(alternatives)
        .map(|(value, alternative)| {
            (
                [name.as_str(), &pascal(value)].concat(),
                composed(alternative),
            )
        })
        .collect();
    let reference = |variant: &str| [keyword::REFERENCE_PREFIX, variant].concat();
    let mapping: Members = values
        .iter()
        .zip(&variants)
        .map(|(value, (variant, _))| (value.clone(), Value::String(reference(variant))))
        .collect();
    let references: Vec<Value> = variants
        .iter()
        .map(|(variant, _)| json!({ keyword::REF: reference(variant) }))
        .collect();
    let union: Members = [
        (keyword::ONE_OF.to_owned(), Value::Array(references)),
        (
            keyword::DISCRIMINATOR.to_owned(),
            json!({ keyword::PROPERTY_NAME: member, keyword::MAPPING: mapping }),
        ),
    ]
    .into_iter()
    .chain(
        schema
            .get(keyword::DESCRIPTION)
            .map(|description| (keyword::DESCRIPTION.to_owned(), description.clone())),
    )
    .collect();
    [(name, Value::Object(union))]
        .into_iter()
        .chain(variants)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(schemas: &Value) -> Value {
        json!({"components": {"schemas": schemas}})
    }

    #[test]
    fn unions_of_constants_become_closed_enums() {
        let shaped = for_generators(document(&json!({"Mode": {
            "description": "How.",
            "oneOf": [
                {"type": "string", "enum": ["fast"]},
                {"type": "string", "const": "safe", "description": "Checks first."},
            ],
        }})));
        assert_eq!(
            shaped["components"]["schemas"]["Mode"],
            json!({"type": "string", "enum": ["fast", "safe"],
                   "description": "How.\n\n- `safe`: Checks first."})
        );
    }

    #[test]
    fn optional_members_and_parameters_are_absent_rather_than_null() {
        let nullable = json!({"anyOf": [{"$ref": "#/components/schemas/Mode"}, {"type": "null"}]});
        let shaped = for_generators(json!({
            "components": {"schemas": {"Settings": {
                "type": "object",
                "properties": {"optional": nullable, "required": nullable},
                "required": ["required"],
            }}},
            "parameters": [{"in": "query", "name": "mode", "schema": nullable}],
        }));
        let settings = &shaped["components"]["schemas"]["Settings"]["properties"];
        assert_eq!(
            settings["optional"],
            json!({"$ref": "#/components/schemas/Mode"})
        );
        assert_eq!(
            settings["required"]["oneOf"][1],
            json!({"type": "null"}),
            "required members stay nullable, as oneOf"
        );
        assert_eq!(
            shaped["parameters"][0]["schema"],
            json!({"$ref": "#/components/schemas/Mode"})
        );
    }

    #[test]
    fn tagged_unions_become_named_alternatives_with_a_discriminator() {
        let shaped = for_generators(document(&json!({"Mapping": {
            "description": "What a mapper does.",
            "oneOf": [
                {"type": "object", "properties": {"type": {"const": "hardcoded_role"},
                                                  "role": {"type": "string"}},
                 "required": ["type", "role"]},
                {"$ref": "#/components/schemas/Custom",
                 "properties": {"type": {"type": "string", "enum": ["custom"]}},
                 "required": ["type"]},
            ],
        }})));
        let schemas = &shaped["components"]["schemas"];
        assert_eq!(
            schemas["Mapping"],
            json!({
                "description": "What a mapper does.",
                "oneOf": [{"$ref": "#/components/schemas/MappingHardcodedRole"},
                          {"$ref": "#/components/schemas/MappingCustom"}],
                "discriminator": {"propertyName": "type", "mapping": {
                    "hardcoded_role": "#/components/schemas/MappingHardcodedRole",
                    "custom": "#/components/schemas/MappingCustom",
                }},
            })
        );
        assert_eq!(
            schemas["MappingHardcodedRole"]["required"],
            json!(["type", "role"])
        );
        assert_eq!(
            schemas["MappingCustom"]["allOf"][0],
            json!({"$ref": "#/components/schemas/Custom"})
        );
    }

    #[test]
    fn unions_keyed_by_their_variant_keep_their_alternatives() {
        let union = json!({"oneOf": [
            {"type": "string", "const": "all"},
            {"type": "object", "properties": {"only": {"type": "array"}}, "required": ["only"]},
        ]});
        let shaped = for_generators(document(&json!({"Targets": union.clone()})));
        assert_eq!(shaped["components"]["schemas"]["Targets"], union);
    }
}
