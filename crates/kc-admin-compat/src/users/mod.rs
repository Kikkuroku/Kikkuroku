mod document;
mod entries;
mod groups;
mod representation;

use std::collections::BTreeMap;

use axum::Router;
use axum::routing::{get, put};
use serde::Deserialize;

use crate::vocabulary::{DEFAULT_MAX_RESULTS, SEPARATOR, capture, param, segment};

use self::entries::{count, create, list, read, remove, update};
use self::groups::{groups, join, leave};
pub(crate) use self::representation::KcUser;

pub(super) const UNKNOWN_ACTION: &str = "unknown required action";

pub(super) const INVALID_USERNAME: &str = "a user needs a valid username";

#[derive(Debug, Deserialize)]
pub(super) struct RealmPath {
    realm: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct UserPath {
    realm: String,
    user: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct MembershipPath {
    realm: String,
    user: String,
    group: String,
}

pub(crate) fn routes(prefix: &str) -> Router<Router> {
    let users = |rest: &[&str]| {
        [prefix, &realm_path(), SEPARATOR, segment::USERS]
            .into_iter()
            .chain(rest.iter().flat_map(|part| [SEPARATOR, part]))
            .collect::<String>()
    };
    Router::new()
        .route(&users(&[]), get(list).post(create))
        .route(&users(&[segment::COUNT]), get(count))
        .route(
            &users(&[capture::USER]),
            get(read).put(update).delete(remove),
        )
        .route(&users(&[capture::USER, segment::GROUPS]), get(groups))
        .route(
            &users(&[capture::USER, segment::GROUPS, capture::GROUP]),
            put(join).delete(leave),
        )
}

/// `/admin/realms/{realm}`.
pub(crate) fn realm_path() -> String {
    [
        SEPARATOR,
        segment::ADMIN,
        SEPARATOR,
        segment::REALMS,
        SEPARATOR,
        capture::REALM,
    ]
    .concat()
}

/// The native filters and page of a Keycloak user query.
pub(super) fn user_query(
    query: &BTreeMap<String, String>,
) -> (Vec<(&'static str, String)>, u32, Option<u32>) {
    let filters = param::USER_FILTERS
        .into_iter()
        .filter_map(|name| query.get(name).map(|value| (name, value.clone())))
        .collect();
    let first = query
        .get(param::FIRST)
        .and_then(|first| first.parse().ok())
        .unwrap_or_default();
    let max = query
        .get(param::MAX)
        .map_or(Some(DEFAULT_MAX_RESULTS), |max| max.parse().ok());
    (filters, first, max)
}
