use axum::http::Method;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Map, Value, json};

use crate::context::Ctx;
use crate::error::CompatError;
use crate::native::Native;
use crate::users::realm_path;
use crate::vocabulary::profile::{POLICIES, VALIDATORS};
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
    let attributes: Vec<Value> = profile[profile::ATTRIBUTES]
        .as_array()
        .into_iter()
        .flatten()
        .map(|attribute| {
            let access = attribute[profile::ACCESS].as_str().unwrap_or_default();
            json!({
                profile::NAME: attribute[profile::NAME],
                profile::DISPLAY_NAME: attribute[profile::DISPLAY_NAME],
                profile::GROUP: attribute[profile::GROUP],
                profile::MULTIVALUED: attribute[profile::MULTIVALUED],
                profile::REQUIRED: access == profile::ACCESS_REQUIRED,
                profile::READ_ONLY: access == profile::ACCESS_READ_ONLY,
            })
        })
        .collect();
    Ok(json!({ profile::ATTRIBUTES: attributes, profile::GROUPS: [] }))
}

fn object(value: &Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

fn renamed(map: &Map<String, Value>, renames: &[(&str, &str)]) -> Map<String, Value> {
    map.iter()
        .map(|(name, value)| {
            let name = renames
                .iter()
                .find(|(from, _)| from == name)
                .map_or(name.as_str(), |(_, to)| to);
            (name.to_owned(), value.clone())
        })
        .collect()
}

/// Keycloak's `UPConfig` of a native user profile.
fn to_keycloak(config: &Value) -> Value {
    let attributes: Vec<Value> = config[profile::ATTRIBUTES]
        .as_array()
        .into_iter()
        .flatten()
        .map(|attribute| {
            let validations: Map<String, Value> = attribute[profile::VALIDATIONS]
                .as_array()
                .into_iter()
                .flatten()
                .map(validation_to_keycloak)
                .collect();
            let selector = attribute[profile::SELECTOR]
                .as_array()
                .map(|scopes| json!({ profile::SCOPES: scopes }));
            let members = object(attribute)
                .into_iter()
                .filter(|(name, _)| {
                    ![profile::VALIDATIONS, profile::SELECTOR].contains(&name.as_str())
                })
                .chain([(profile::VALIDATIONS.to_owned(), Value::Object(validations))])
                .chain(selector.map(|selector| (profile::SELECTOR.to_owned(), selector)))
                .collect();
            Value::Object(members)
        })
        .collect();
    let policy = config[profile::UNMANAGED_ATTRIBUTES]
        .as_str()
        .and_then(|policy| POLICIES.iter().find(|(_, native)| *native == policy))
        .map(|(keycloak, _)| Value::from(*keycloak));
    let members: Map<String, Value> = [
        (profile::ATTRIBUTES, Some(Value::from(attributes))),
        (profile::GROUPS, Some(config[profile::GROUPS].clone())),
        (profile::UNMANAGED_ATTRIBUTE_POLICY, policy),
    ]
    .into_iter()
    .filter_map(|(name, value)| value.map(|value| (name.to_owned(), value)))
    .collect();
    Value::Object(members)
}

fn validation_to_keycloak(validation: &Value) -> (String, Value) {
    let kind = validation[profile::TYPE].as_str().unwrap_or_default();
    let config: Map<String, Value> = object(validation)
        .into_iter()
        .filter(|(name, _)| name != profile::TYPE)
        .collect();
    match VALIDATORS.iter().find(|(_, native)| *native == kind) {
        Some((name, _)) => (
            (*name).to_owned(),
            Value::Object(renamed(
                &config,
                &[
                    (profile::ERROR_MESSAGE, profile::KEYCLOAK_ERROR_MESSAGE),
                    (profile::VALUES, profile::OPTIONS),
                ],
            )),
        ),
        None => (
            config[profile::VALIDATOR]
                .as_str()
                .unwrap_or(kind)
                .to_owned(),
            config[profile::CONFIG].clone(),
        ),
    }
}

/// The native user profile of Keycloak's `UPConfig`.
fn to_native(config: &Value) -> Value {
    let attributes: Vec<Value> = config[profile::ATTRIBUTES]
        .as_array()
        .into_iter()
        .flatten()
        .map(|attribute| {
            let validations: Vec<Value> = object(&attribute[profile::VALIDATIONS])
                .iter()
                .map(|(name, config)| validation_to_native(name, config))
                .collect();
            let selector = attribute[profile::SELECTOR][profile::SCOPES].clone();
            let annotations: Map<String, Value> = object(&attribute[profile::ANNOTATIONS])
                .into_iter()
                .map(|(name, value)| (name, Value::from(text(&value))))
                .collect();
            let members = object(attribute)
                .into_iter()
                .filter(|(name, _)| {
                    [
                        profile::NAME,
                        profile::DISPLAY_NAME,
                        profile::GROUP,
                        profile::MULTIVALUED,
                        profile::REQUIRED,
                        profile::PERMISSIONS,
                        profile::DEFAULT_VALUE,
                    ]
                    .contains(&name.as_str())
                })
                .chain([
                    (profile::VALIDATIONS.to_owned(), Value::from(validations)),
                    (profile::ANNOTATIONS.to_owned(), Value::Object(annotations)),
                ])
                .chain((!selector.is_null()).then(|| (profile::SELECTOR.to_owned(), selector)))
                .collect();
            Value::Object(members)
        })
        .collect();
    let policy = config[profile::UNMANAGED_ATTRIBUTE_POLICY]
        .as_str()
        .and_then(|policy| POLICIES.iter().find(|(keycloak, _)| *keycloak == policy))
        .map_or(profile::DISABLED, |(_, native)| native);
    json!({
        profile::ATTRIBUTES: attributes,
        profile::GROUPS: config[profile::GROUPS].as_array().cloned().unwrap_or_default(),
        profile::UNMANAGED_ATTRIBUTES: policy,
    })
}

fn validation_to_native(name: &str, config: &Value) -> Value {
    let config = object(config);
    match VALIDATORS.iter().find(|(keycloak, _)| *keycloak == name) {
        Some((_, kind)) => {
            let numbers = [profile::MIN, profile::MAX];
            let members: Map<String, Value> = renamed(
                &config,
                &[
                    (profile::KEYCLOAK_ERROR_MESSAGE, profile::ERROR_MESSAGE),
                    (profile::OPTIONS, profile::VALUES),
                ],
            )
            .into_iter()
            .map(|(member, value)| {
                let value = match (&value, numbers.contains(&member.as_str())) {
                    (Value::String(number), true) => number
                        .parse::<i64>()
                        .map(Value::from)
                        .or_else(|_| number.parse::<f64>().map(Value::from))
                        .unwrap_or_else(|_| value.clone()),
                    _ => value,
                };
                (member, value)
            })
            .chain([(profile::TYPE.to_owned(), Value::from(*kind))])
            .collect();
            Value::Object(members)
        }
        None => json!({
            profile::TYPE: profile::CUSTOM,
            profile::VALIDATOR: name,
            profile::CONFIG: config
                .into_iter()
                .map(|(member, value)| (member, Value::from(text(&value))))
                .collect::<Map<String, Value>>(),
        }),
    }
}

fn text(value: &Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}
