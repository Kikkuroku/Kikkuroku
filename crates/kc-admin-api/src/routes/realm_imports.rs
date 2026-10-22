use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use kc_core::{RealmBlueprint, create_realm, default_keys};
use kc_model::{AdminResource, Realm, RealmId};
use serde::Deserialize;

use super::realms::realm_path;
use super::tenant_route;
use crate::error::{AdminError, FieldError};
use crate::extract::{Body, Params};
use crate::representation::RealmRepresentation;
use crate::request::{Change, ManageRealms, TenantRequest};
use crate::state::AdminState;
use crate::transfer::{ImportReport, ImportStrategy, RealmDocument, Snapshot, Target, apply, plan};
use crate::vocabulary::{document as member, segment, separator};

const NAME_REQUIRED: &str = "an imported realm needs a name";

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportOptions {
    #[serde(default)]
    strategy: ImportStrategy,
    /// Plan the import without keeping anything.
    #[serde(default)]
    dry_run: bool,
}

pub(super) fn routes() -> Router<AdminState> {
    Router::new().route(&tenant_route(&[segment::REALM_IMPORTS]), post(import))
}

/// A new realm from the blueprint, filled with what `document` holds, in one transaction: either
/// everything is created or nothing is. The document's entities that the blueprint created
/// already are refused or skipped by the strategy.
async fn import(
    request: TenantRequest<ManageRealms>,
    Params(options): Params<ImportOptions>,
    Body(document): Body<RealmDocument>,
) -> Result<(StatusCode, Json<ImportReport>), AdminError> {
    let name = document.realm.name.clone().ok_or_else(|| {
        let at = [member::REALM, separator::FIELD, member::NAME].concat();
        AdminError::validation(vec![FieldError::new(at, NAME_REQUIRED)])
    })?;
    let id = RealmId::generate();
    let realm = document
        .realm
        .clone()
        .apply(Realm::new(id, request.tenant.context(), name))
        .map_err(|errors| {
            AdminError::validation(
                errors
                    .into_iter()
                    .map(|error| error.within(member::REALM))
                    .collect(),
            )
        })?;
    let keys = default_keys(request.tenant.context().realm(id), request.now).await?;
    let created = create_realm(request.tx.as_ref(), RealmBlueprint::new(realm), keys).await?;
    let snapshot = Snapshot::load(request.tx.as_ref(), created.clone(), &document).await?;
    let planned = plan(&document, &snapshot, options.strategy, request.now)?;
    let report = ImportReport {
        realm: RealmRepresentation::from(&created),
        dry_run: options.dry_run,
        created: planned.created,
        skipped: planned.skipped,
    };
    if options.dry_run {
        request.close().await?;
        return Ok((StatusCode::OK, Json(report)));
    }
    let target = Target {
        tx: request.tx.as_ref(),
        realm: &created,
        hashing: request.state.hashing(),
        now: request.now,
    };
    apply(&target, planned.steps).await?;
    let change = Change::create(AdminResource::Realm, &realm_path(&created.name))
        .with_representation(&report.realm);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(report)))
}
