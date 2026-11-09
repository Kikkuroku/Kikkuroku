mod lookup;
mod mappers;
mod operations;
mod providers;

use chrono::TimeDelta;
use kc_model::{Component, ComponentId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::realm_route;
use crate::api::{Api, Doc, delete, get, post};
use crate::representation::{Count, UserFederationRepresentation};
use crate::vocabulary::{capture, segment, tag};

use self::mappers::mapper_routes;
use self::operations::{check, check_settings, remove_users, sync, unlink_users};
use self::providers::{create, list, read, remove, update};

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct ProviderPath {
    federation_provider: ComponentId,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct MapperPath {
    federation_mapper: ComponentId,
}

/// Whether a provider can be reached with its settings.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct FederationCheck {
    outcome: CheckOutcome,
    /// What failed, as the provider reported it.
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(super) enum CheckOutcome {
    Reachable,
    /// No server answered in time, or TLS failed.
    Unavailable,
    /// The settings are unusable, e.g. the realm's bind is refused.
    Misconfigured,
    /// The directory answered with an error.
    Refused,
}

/// Which users a sync reads.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum SyncRequest {
    /// Every user; the copies of users the provider no longer has are deleted.
    Full,
    /// The users the provider changed since `since`, by default within the last day.
    Changed {
        #[serde(default)]
        since: Option<Timestamp>,
    },
}

/// What a sync did.
#[derive(Debug, Clone, Copy, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct SyncReport {
    added: u64,
    refreshed: u64,
    removed: u64,
    /// Users not imported, e.g. clashing with another user of the realm.
    failed: u64,
}

/// How far back a changed-users sync looks by default.
pub(super) const CHANGED_SYNC_LOOKBACK: TimeDelta = TimeDelta::days(1);

pub(super) fn routes() -> Api {
    let route = |rest: &[&str]| realm_route(&[&[segment::USER_FEDERATION], rest].concat());
    let provider = |rest: &[&str]| route(&[&[capture::FEDERATION_PROVIDER], rest].concat());
    Api::new(tag::USER_FEDERATION)
        .route(
            &route(&[]),
            get(
                list,
                Doc::new("List the realm's LDAP user federation providers")
                    .ok::<Vec<UserFederationRepresentation>>(),
            )
            .post(
                create,
                Doc::new("Add an LDAP provider, with the default mappers of its vendor")
                    .body::<UserFederationRepresentation>()
                    .created::<UserFederationRepresentation>(),
            ),
        )
        .route(
            &route(&[segment::CHECKS]),
            post(
                check_settings,
                Doc::new(
                    "Check that LDAP settings not saved yet reach the directory and bind; with the \
                     id of a provider, its bind password stays while the bind name does",
                )
                .body::<UserFederationRepresentation>()
                .ok::<FederationCheck>(),
            ),
        )
        .route(
            &provider(&[]),
            get(
                read,
                Doc::new("Read an LDAP provider")
                    .ok::<UserFederationRepresentation>()
                    .versioned(),
            )
            .put(
                update,
                Doc::new("Update an LDAP provider")
                    .body::<UserFederationRepresentation>()
                    .ok::<UserFederationRepresentation>()
                    .versioned(),
            )
            .delete(
                remove,
                Doc::new("Delete an LDAP provider with its mappers and the users imported from it")
                    .no_content(),
            ),
        )
        .route(
            &provider(&[segment::CHECKS]),
            post(
                check,
                Doc::new("Check that an LDAP provider can be reached and binds")
                    .ok::<FederationCheck>(),
            ),
        )
        .route(
            &provider(&[segment::SYNCS]),
            post(
                sync,
                Doc::new("Import or refresh an LDAP provider's users now")
                    .body::<SyncRequest>()
                    .ok::<SyncReport>(),
            ),
        )
        .route(
            &provider(&[segment::USERS]),
            delete(
                remove_users,
                Doc::new("Delete the users imported from an LDAP provider").ok::<Count>(),
            ),
        )
        .route(
            &provider(&[segment::UNLINKS]),
            post(
                unlink_users,
                Doc::new("Make the users imported from an LDAP provider local users").ok::<Count>(),
            ),
        )
        .merge(mapper_routes())
}

pub(super) fn provider_path(provider: &Component) -> [String; 2] {
    [segment::USER_FEDERATION.to_owned(), provider.id.to_string()]
}

pub(super) fn mapper_path(provider: &Component, mapper: &Component) -> [String; 4] {
    [
        segment::USER_FEDERATION.to_owned(),
        provider.id.to_string(),
        segment::MAPPERS.to_owned(),
        mapper.id.to_string(),
    ]
}
