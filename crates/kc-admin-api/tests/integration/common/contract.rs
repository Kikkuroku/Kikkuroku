//! Responses checked against the OpenAPI document: every status an operation answers with is
//! documented, and every body matches its schema.

use std::sync::LazyLock;

use axum::http::{Method, StatusCode};
use kc_openapi::testkit::Contract;
use serde_json::Value;

static CONTRACT: LazyLock<Contract> =
    LazyLock::new(|| Contract::new(kc_admin_api::openapi().unwrap()));

const TENANT_PREFIX: &str = "/t/";
const SEPARATOR: &str = "/";

/// Panics unless the answer `status`/`body` to `method path` is one the document describes.
pub fn check(method: &Method, path: &str, status: StatusCode, body: &Value, empty: bool) {
    let path = path
        .strip_prefix(TENANT_PREFIX)
        .and_then(|rest| rest.split_once(SEPARATOR))
        .map_or(path.to_owned(), |(_, rest)| [SEPARATOR, rest].concat());
    CONTRACT.check(method, &path, status, body, empty);
}
