use std::collections::BTreeMap;

use axum::extract::{Path, Query};
use axum::http::{Method, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, NaiveDate, NaiveTime, TimeDelta, Utc};
use kc_model::SaturatingTime;
use serde::Serialize;
use serde_json::Value;

use crate::context::{Ctx, TenantCtx};
use crate::error::CompatError;
use crate::import;
use crate::json::{member, present, text};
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
    let realms = [
        prefix,
        SEPARATOR,
        segment::ADMIN,
        SEPARATOR,
        segment::REALMS,
    ]
    .concat();
    let realm = [prefix, &realm_path()].concat();
    Router::new()
        .route(&realms, get(list).post(import::import))
        .route(&realm, get(read).delete(remove))
        .route(
            &[&realm, SEPARATOR, segment::ADMIN_EVENTS].concat(),
            get(admin_events),
        )
}

async fn read(Ctx(native): Ctx) -> Result<Json<KcRealm>, CompatError> {
    let realm: Value = native.expect(Method::GET, &[], &[], None::<&()>).await?;
    Ok(Json(kc_realm(&realm)))
}

async fn list(TenantCtx(tenant): TenantCtx) -> Result<Json<Vec<KcRealm>>, CompatError> {
    let realms: Vec<Value> = tenant.realms().collect(&[], &[], 0, None).await?;
    Ok(Json(realms.iter().map(kc_realm).collect()))
}

async fn remove(
    TenantCtx(tenant): TenantCtx,
    Path(params): Path<BTreeMap<String, String>>,
) -> Result<StatusCode, CompatError> {
    let realm = params.get(param::REALM).map_or("", String::as_str);
    tenant
        .realms()
        .empty(Method::DELETE, &[realm], None::<&()>)
        .await
}

fn kc_realm(realm: &Value) -> KcRealm {
    KcRealm {
        id: text(member(realm, event::ID)),
        realm: text(member(realm, event::NAME)),
        display_name: text(member(realm, event::DISPLAY_NAME)),
        enabled: member(realm, event::ENABLED).as_bool(),
    }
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
                .map(|date| day_bound(date, end_of_day))
        })?;
    Some(at.to_rfc3339())
}

/// The first, or with `end_of_day` the last, millisecond of `date`.
fn day_bound(date: NaiveDate, end_of_day: bool) -> DateTime<Utc> {
    let start = date.and_time(NaiveTime::MIN).and_utc();
    if end_of_day {
        start
            .saturating_add(TimeDelta::days(1))
            .saturating_sub(TimeDelta::milliseconds(1))
    } else {
        start
    }
}

/// Milliseconds since the epoch of an RFC 3339 instant; zero when there is none.
fn epoch_millis(value: &Value) -> i64 {
    value
        .as_str()
        .and_then(|time| DateTime::parse_from_rfc3339(time).ok())
        .map_or(0, |time| time.timestamp_millis())
}

fn upper(value: &Value) -> String {
    value.as_str().map(str::to_uppercase).unwrap_or_default()
}

async fn admin_events(
    Ctx(native): Ctx,
    Query(query): Query<BTreeMap<String, String>>,
) -> Result<Json<Vec<KcAdminEvent>>, CompatError> {
    let lower = |name: &str| query.get(name).map(|value| value.to_lowercase());
    let date = |name: &str, end_of_day| query.get(name).and_then(|raw| instant(raw, end_of_day));
    let filters: Vec<(&'static str, String)> = present([
        (event::OPERATION, lower(event::OPERATION_TYPES)),
        (event::RESOURCE, lower(event::RESOURCE_TYPES)),
        (event::ACTOR, query.get(event::AUTH_USER).cloned()),
        (event::FROM, date(event::DATE_FROM, false)),
        (event::TO, date(event::DATE_TO, true)),
    ])
    .collect();
    let (first, max) = page(&query);
    let events: Vec<Value> = native
        .collect_listed(&[segment::ADMIN_EVENTS], &filters, first, max)
        .await?;
    Ok(Json(events.iter().map(to_keycloak).collect()))
}

fn to_keycloak(native: &Value) -> KcAdminEvent {
    let actor = member(native, event::ACTOR);
    KcAdminEvent {
        time: epoch_millis(member(native, event::TIME)),
        realm_id: text(member(actor, event::REALM_ID)),
        auth_details: KcAuthDetails {
            realm_id: text(member(actor, event::REALM_ID)),
            client_id: text(member(actor, param::CLIENT_ID)),
            user_id: text(member(actor, event::USER_ID)),
            ip_address: text(member(actor, event::IP_ADDRESS)),
        },
        operation_type: upper(member(native, event::OPERATION)),
        resource_type: upper(member(native, event::RESOURCE)),
        resource_path: text(member(native, event::RESOURCE_PATH)),
        representation: text(member(native, event::REPRESENTATION)),
        error: text(member(native, event::ERROR)),
    }
}
