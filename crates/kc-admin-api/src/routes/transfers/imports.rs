use axum::Json;
use axum::http::StatusCode;
use kc_model::AdminResource;

use super::super::realms::realm_path;
use crate::error::AdminError;
use crate::extract::{Document, Params};
use crate::request::{AdminRequest, AdministerRealm, Change, ManageRealms, TenantRequest};
use crate::transfer::{
    ImportReport, ImportRun, RealmDocument, import_into, import_new, within_one_import,
};
use crate::vocabulary::segment;

use super::{ImportOptions, NewRealmOptions};

/// A new realm from the blueprint, filled with what `document` holds, in one transaction: either
/// everything is created or nothing is. The document's entities that the blueprint created
/// already are refused, skipped or overwritten by the strategy.
pub(super) async fn import_realm(
    request: TenantRequest<ManageRealms>,
    Params(options): Params<NewRealmOptions>,
    Document(document): Document<RealmDocument>,
) -> Result<(StatusCode, Json<ImportReport>), AdminError> {
    within_one_import(&document)?;
    let run = ImportRun {
        run: options.run(),
        hashing: request.state.hashing(),
        verifiers: request.state.verifiers(),
        presets: request.state.presets(),
        validators: request.state.validators(),
        quotas: request.state.quotas(&request.tenant),
        components: request.state.components(),
        scanner: request.state.scanner(),
        now: request.now,
    };
    let imported = Box::pin(import_new(
        request.tx.as_ref(),
        request.tenant.context(),
        &document,
        options.strategy,
        run,
    ))
    .await?;
    if !imported.changed {
        request.close().await?;
        return Ok((StatusCode::OK, Json(imported.report)));
    }
    let change = Change::create(AdminResource::Realm, &realm_path(&imported.realm.name))
        .with_representation(&imported.report.realm);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(imported.report)))
}

/// Writes what `document` holds into the realm in one transaction. The document's entities the
/// realm holds are refused, skipped or overwritten by the strategy, and pruning deletes what
/// earlier imports created and the document leaves out.
pub(super) async fn import(
    request: AdminRequest<AdministerRealm>,
    Params(options): Params<ImportOptions>,
    Document(document): Document<RealmDocument>,
) -> Result<Json<ImportReport>, AdminError> {
    within_one_import(&document)?;
    let run = ImportRun {
        run: options.run(),
        hashing: request.state.hashing(),
        verifiers: request.state.verifiers(),
        presets: request.state.presets(),
        validators: request.state.validators(),
        quotas: request.state.quotas(&request.tenant),
        components: request.state.components(),
        scanner: request.state.scanner(),
        now: request.now,
    };
    let imported = Box::pin(import_into(
        request.tx.as_ref(),
        request.realm.clone(),
        &document,
        options.policy(),
        run,
    ))
    .await?;
    if !imported.changed {
        request.close().await?;
        return Ok(Json(imported.report));
    }
    let change = Change::action(AdminResource::Realm, &[segment::IMPORTS])
        .with_representation(&imported.report);
    request.with_realm(imported.realm).commit([change]).await?;
    Ok(Json(imported.report))
}
