use axum::http::Method;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Map, Value, json};

use crate::context::Ctx;
use crate::error::CompatError;
use crate::json::{
    elements, member, members, only, renamed, reversed, stringified, translated, with_members,
    without,
};
use crate::native::Native;
use crate::users::realm_path;
use crate::vocabulary::profile::{
    CONFIG_RENAMES, INPUT_ANNOTATIONS, INPUT_KINDS, NATIVE_ATTRIBUTE_MEMBERS, POLICIES, VALIDATORS,
};
use crate::vocabulary::{SEPARATOR, profile, segment};

pub(crate) fn routes(prefix: &str) -> Router<Router> {
    let path = [
        prefix,
        &realm_path(),
        SEPARATOR,
        segment::USERS,
        SEPARATOR,
        segment::PROFILE,
    ]
    .concat();
    Router::new().route(&path, get(read).put(replace))
}

const SETTINGS: [&str; 2] = [segment::SETTINGS, segment::USER_PROFILE];

async fn read(Ctx(native): Ctx) -> Result<Json<Value>, CompatError> {
    let config: Value = native
        .expect(Method::GET, &SETTINGS, &[], None::<&()>)
        .await?;
    Ok(Json(to_keycloak(&config)))
}

async fn replace(Ctx(native): Ctx, Json(body): Json<Value>) -> Result<Json<Value>, CompatError> {
    let stored: Value = native
        .expect(Method::PUT, &SETTINGS, &[], Some(&to_native(&body)))
        .await?;
    Ok(Json(to_keycloak(&stored)))
}

/// Keycloak's `userProfileMetadata` of a user, from the native per-user profile.
pub(crate) async fn metadata(native: &Native, user: &str) -> Result<Value, CompatError> {
    let profile: Value = native
        .expect(
            Method::GET,
            &[segment::USERS, user, segment::PROFILE],
            &[],
            None::<&()>,
        )
        .await?;
    let attributes: Vec<Value> = elements(member(&profile, profile::ATTRIBUTES))
        .map(attribute_metadata)
        .collect();
    Ok(json!({ profile::ATTRIBUTES: attributes, profile::GROUPS: [] }))
}

/// One attribute of Keycloak's `userProfileMetadata`.
fn attribute_metadata(attribute: &Value) -> Value {
    let access = member(attribute, profile::ACCESS)
        .as_str()
        .unwrap_or_default();
    json!({
        profile::NAME: member(attribute, profile::NAME),
        profile::DISPLAY_NAME: member(attribute, profile::DISPLAY_NAME),
        profile::GROUP: member(attribute, profile::GROUP),
        profile::MULTIVALUED: member(attribute, profile::MULTIVALUED),
        profile::REQUIRED: access == profile::ACCESS_REQUIRED,
        profile::READ_ONLY: access == profile::ACCESS_READ_ONLY,
    })
}

/// Keycloak's `UPConfig` of a native user profile.
fn to_keycloak(config: &Value) -> Value {
    let attributes: Vec<Value> = elements(member(config, profile::ATTRIBUTES))
        .map(attribute_to_keycloak)
        .collect();
    with_members(
        Value::Object(Map::new()),
        [
            (profile::ATTRIBUTES, Some(Value::from(attributes))),
            (
                profile::GROUPS,
                Some(member(config, profile::GROUPS).clone()),
            ),
            (
                profile::UNMANAGED_ATTRIBUTE_POLICY,
                policy_to_keycloak(member(config, profile::UNMANAGED_ATTRIBUTES)),
            ),
        ],
    )
}

fn attribute_to_keycloak(attribute: &Value) -> Value {
    let validations: Map<String, Value> = elements(member(attribute, profile::VALIDATIONS))
        .map(validation_to_keycloak)
        .collect();
    let selector = member(attribute, profile::SELECTOR)
        .as_array()
        .map(|scopes| json!({ profile::SCOPES: scopes }));
    let kept = without(
        members(attribute),
        &[profile::VALIDATIONS, profile::SELECTOR, profile::INPUT],
    );
    let annotations = members(member(attribute, profile::ANNOTATIONS))
        .into_iter()
        .chain(input_to_keycloak(member(attribute, profile::INPUT)))
        .collect();
    with_members(
        Value::Object(kept),
        [
            (profile::VALIDATIONS, Some(Value::Object(validations))),
            (profile::ANNOTATIONS, Some(Value::Object(annotations))),
            (profile::SELECTOR, selector),
        ],
    )
}

/// Keycloak's annotations of a native input; text inputs need no `inputType`.
fn input_to_keycloak(input: &Value) -> Map<String, Value> {
    let kind = member(input, profile::KIND)
        .as_str()
        .filter(|kind| *kind != profile::TEXT)
        .and_then(|native| translated(&reversed(&INPUT_KINDS), native));
    renamed(
        without(members(input), &[profile::KIND]),
        &reversed(&INPUT_ANNOTATIONS),
    )
    .into_iter()
    .chain(kind.map(|kind| (profile::INPUT_TYPE.to_owned(), Value::from(kind))))
    .collect()
}

/// Keycloak leaves the policy out when unmanaged attributes are disabled.
fn policy_to_keycloak(policy: &Value) -> Option<Value> {
    policy
        .as_str()
        .and_then(|native| translated(&reversed(&POLICIES), native))
        .map(Value::from)
}

/// A native validation as one entry of Keycloak's validator map.
fn validation_to_keycloak(validation: &Value) -> (String, Value) {
    let kind = member(validation, profile::TYPE)
        .as_str()
        .unwrap_or_default();
    let config = without(members(validation), &[profile::TYPE]);
    match translated(&reversed(&VALIDATORS), kind) {
        Some(name) => (
            name.to_owned(),
            Value::Object(renamed(config, &reversed(&CONFIG_RENAMES))),
        ),
        None => custom_validator_to_keycloak(&config, kind),
    }
}

fn custom_validator_to_keycloak(config: &Map<String, Value>, kind: &str) -> (String, Value) {
    let name = config
        .get(profile::VALIDATOR)
        .and_then(Value::as_str)
        .unwrap_or(kind);
    let settings = config.get(profile::CONFIG).cloned().unwrap_or_default();
    (name.to_owned(), settings)
}

/// The native user profile of Keycloak's `UPConfig`.
pub(crate) fn to_native(config: &Value) -> Value {
    let attributes: Vec<Value> = elements(member(config, profile::ATTRIBUTES))
        .map(attribute_to_native)
        .collect();
    let groups: Vec<Value> = elements(member(config, profile::GROUPS)).cloned().collect();
    json!({
        profile::ATTRIBUTES: attributes,
        profile::GROUPS: groups,
        profile::UNMANAGED_ATTRIBUTES: policy_to_native(member(config, profile::UNMANAGED_ATTRIBUTE_POLICY)),
    })
}

fn attribute_to_native(attribute: &Value) -> Value {
    let validations: Vec<Value> = members(member(attribute, profile::VALIDATIONS))
        .iter()
        .map(|(name, config)| validation_to_native(name, config))
        .collect();
    let (input, annotations) = input_to_native(members(member(attribute, profile::ANNOTATIONS)));
    let selector = Some(member(member(attribute, profile::SELECTOR), profile::SCOPES).clone())
        .filter(|scopes| !scopes.is_null());
    let kept = only(members(attribute), &NATIVE_ATTRIBUTE_MEMBERS);
    with_members(
        Value::Object(kept),
        [
            (profile::VALIDATIONS, Some(Value::from(validations))),
            (profile::INPUT, Some(input)),
            (
                profile::ANNOTATIONS,
                Some(Value::Object(stringified(annotations))),
            ),
            (profile::SELECTOR, selector),
        ],
    )
}

/// The native input of Keycloak's input annotations, and the annotations left; an input type
/// without a native kind stays an annotation.
fn input_to_native(annotations: Map<String, Value>) -> (Value, Map<String, Value>) {
    let kind = annotations
        .get(profile::INPUT_TYPE)
        .and_then(Value::as_str)
        .and_then(|keycloak| translated(&INPUT_KINDS, keycloak));
    let hint_names: Vec<&str> = INPUT_ANNOTATIONS.iter().map(|(name, _)| *name).collect();
    let input = renamed(only(annotations.clone(), &hint_names), &INPUT_ANNOTATIONS)
        .into_iter()
        .chain(kind.map(|kind| (profile::KIND.to_owned(), Value::from(kind))))
        .collect();
    let taken: Vec<&str> = hint_names
        .into_iter()
        .chain(kind.map(|_| profile::INPUT_TYPE))
        .collect();
    (Value::Object(input), without(annotations, &taken))
}

/// An absent policy means unmanaged attributes are disabled.
fn policy_to_native(policy: &Value) -> &'static str {
    policy
        .as_str()
        .and_then(|keycloak| translated(&POLICIES, keycloak))
        .unwrap_or(profile::DISABLED)
}

/// One entry of Keycloak's validator map as a native validation; validators without a native
/// counterpart become `custom`.
fn validation_to_native(name: &str, config: &Value) -> Value {
    let config = members(config);
    match translated(&VALIDATORS, name) {
        Some(kind) => Value::Object(
            renamed(config, &CONFIG_RENAMES)
                .into_iter()
                .map(numeric_bounds)
                .chain([(profile::TYPE.to_owned(), Value::from(kind))])
                .collect(),
        ),
        None => json!({
            profile::TYPE: profile::CUSTOM,
            profile::VALIDATOR: name,
            profile::CONFIG: stringified(config),
        }),
    }
}

/// Keycloak sends `min` and `max` as strings; the native validations take numbers.
fn numeric_bounds((member, value): (String, Value)) -> (String, Value) {
    let is_bound = [profile::MIN, profile::MAX].contains(&member.as_str());
    let number = value.as_str().filter(|_| is_bound).and_then(|text| {
        text.parse::<i64>()
            .map(Value::from)
            .or_else(|_| text.parse::<f64>().map(Value::from))
            .ok()
    });
    (member, number.unwrap_or(value))
}
