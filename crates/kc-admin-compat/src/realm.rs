use std::collections::BTreeMap;

use axum::extract::Query;
use axum::http::Method;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, NaiveDate, NaiveTime, TimeDelta, Utc};
use serde::Serialize;
use serde_json::Value;

use crate::context::Ctx;
use crate::error::CompatError;
use crate::roles::page;
use crate::users::realm_path;
use crate::vocabulary::{SEPARATOR, event, param, segment};

/// Keycloak's `RealmRepresentation`, the members applications read.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct KcRealm {
    id: Option<String>,
    realm: Option<String>,
    display_name: Option<String>,
    enabled: Option<bool>,
}

/// Keycloak's `AdminEventRepresentation`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct KcAdminEvent {
    time: i64,
    realm_id: Option<String>,
    auth_details: KcAuthDetails,
    operation_type: String,
    resource_type: String,
    resource_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    representation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct KcAuthDetails {
    realm_id: Option<String>,
    client_id: Option<String>,
    user_id: Option<String>,
    ip_address: Option<String>,
}

pub(crate) fn routes(prefix: &str) -> Router<Router> {
    let realm = [prefix, &realm_path()].concat();
    Router::new().route(&realm, get(read)).route(
        &[&realm, SEPARATOR, segment::ADMIN_EVENTS].concat(),
        get(admin_events),
    )
}

fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

async fn read(Ctx(native): Ctx) -> Result<Json<KcRealm>, CompatError> {
    let realm: Value = native.expect(Method::GET, &[], &[], None::<&()>).await?;
    Ok(Json(KcRealm {
        id: text(&realm[event::ID]),
        realm: text(&realm[event::NAME]),
        display_name: text(&realm[event::DISPLAY_NAME]),
        enabled: realm[event::ENABLED].as_bool(),
    }))
}

/// A Keycloak date filter (`yyyy-MM-dd`, or milliseconds since the epoch) as RFC 3339; a date
/// alone means its start, or its end when `end_of_day`.
fn instant(raw: &str, end_of_day: bool) -> Option<String> {
    let at = raw
        .parse::<i64>()
        .ok()
        .and_then(DateTime::<Utc>::from_timestamp_millis)
        .or_else(|| {
            NaiveDate::parse_from_str(raw, event::DATE_FORMAT)
                .ok()
                .map(|date| {
                    let start = date.and_time(NaiveTime::MIN).and_utc();
                    if end_of_day {
                        start + TimeDelta::days(1) - TimeDelta::milliseconds(1)
                    } else {
                        start
                    }
                })
        })?;
    Some(at.to_rfc3339())
}

async fn admin_events(
    Ctx(native): Ctx,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcAdminEvent>>, CompatError> {
    let lower = |name: &str| query.get(name).map(|value| value.to_lowercase());
    let filters: Vec<(&'static str, String)> = [
        (event::OPERATION, lower(event::OPERATION_TYPES)),
        (event::RESOURCE, lower(event::RESOURCE_TYPES)),
        (event::ACTOR, query.get(event::AUTH_USER).cloned()),
        (
            event::FROM,
            query
                .get(event::DATE_FROM)
                .and_then(|raw| instant(raw, false)),
        ),
        (
            event::TO,
            query.get(event::DATE_TO).and_then(|raw| instant(raw, true)),
        ),
    ]
    .into_iter()
    .filter_map(|(name, value)| value.map(|value| (name, value)))
    .collect();
    let (first, max) = page(&query);
    let events: Vec<Value> = native
        .collect(&[segment::ADMIN_EVENTS], &filters, first, max)
        .await?;
    Ok(Json(events.iter().map(to_keycloak).collect()))
}

fn to_keycloak(native: &Value) -> KcAdminEvent {
    let actor = &native[event::ACTOR];
    let upper = |value: &Value| value.as_str().map(str::to_uppercase).unwrap_or_default();
    KcAdminEvent {
        time: native[event::TIME]
            .as_str()
            .and_then(|time| DateTime::parse_from_rfc3339(time).ok())
            .map_or(0, |time| time.timestamp_millis()),
        realm_id: text(&actor[event::REALM_ID]),
        auth_details: KcAuthDetails {
            realm_id: text(&actor[event::REALM_ID]),
            client_id: text(&actor[param::CLIENT_ID]),
            user_id: text(&actor[event::USER_ID]),
            ip_address: text(&actor[event::IP_ADDRESS]),
        },
        operation_type: upper(&native[event::OPERATION]),
        resource_type: upper(&native[event::RESOURCE]),
        resource_path: text(&native[event::RESOURCE_PATH]),
        representation: text(&native[event::REPRESENTATION]),
        error: text(&native[event::ERROR]),
    }
}
