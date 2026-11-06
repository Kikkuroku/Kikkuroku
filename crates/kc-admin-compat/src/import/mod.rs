//! Keycloak's realm import (`POST /admin/realms`) as a native realm document import.

pub(crate) mod mappers;
mod representation;
mod scope_mappings;
mod settings;

use axum::Json;
use axum::http::header::LOCATION;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::Value;

use crate::context::TenantCtx;
use crate::error::CompatError;
use crate::vocabulary::{import, segment};
pub(crate) use representation::KcRealmImport;

/// Creates the realm with what the export holds, in one native transaction: either everything
/// is imported or nothing is. Entities the new realm has from its blueprint are kept.
pub(crate) async fn import(
    TenantCtx(admin): TenantCtx,
    Json(export): Json<KcRealmImport>,
) -> Result<Response, CompatError> {
    let document = export.into_document()?;
    let name = document
        .realm
        .name
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    let _: Value = admin
        .expect(
            Method::POST,
            &[segment::REALM_IMPORTS],
            &[(import::STRATEGY, import::SKIP.to_owned())],
            Some(&document),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        [(LOCATION, admin.realms().location(&[&name]))],
    )
        .into_response())
}
