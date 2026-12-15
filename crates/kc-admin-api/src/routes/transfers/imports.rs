use axum::Json;
use axum::http::StatusCode;
use kc_crypto::PasswordHashing;
use kc_model::AdminResource;

use super::super::realms::realm_path;
use crate::error::AdminError;
use crate::extract::{Document, Params};
use crate::request::{AdminRequest, AdministerRealm, Change, ManageRealms, TenantRequest};
use crate::transfer::{
    ImportReport, ImportRun, RealmDocument, Run, import_into, import_new, with_hashed_passwords,
    within_one_import,
};
use crate::unheld::Unheld;
use crate::vocabulary::segment;

use super::{ImportOptions, NewRealmOptions};

/// `document` as its import takes it, checked and prepared with no transaction held: within
/// the limits of one import and, unless the run is dry, with its plain passwords hashed.
async fn prepared(
    document: RealmDocument,
    run: Run,
    hashing: PasswordHashing,
) -> Result<RealmDocument, AdminError> {
    within_one_import(&document)?;
    match run {
        Run::DryRun => Ok(document),
        Run::Write => with_hashed_passwords(document, hashing).await,
    }
}

/// A new realm from the blueprint, filled with what `document` holds, in one transaction: either
/// everything is created or nothing is. The document's entities that the blueprint created
/// already are refused, skipped or overwritten by the strategy.
pub(super) async fn import_realm(
    unheld: Unheld<TenantRequest<ManageRealms>, Document<RealmDocument>>,
) -> Result<(StatusCode, Json<ImportReport>), AdminError> {
    let (Document(document), reopening) = unheld.split();
    let Params(options): Params<NewRealmOptions> = reopening.extract().await?;
    let document = prepared(document, options.run(), reopening.state.hashing()).await?;
    let request = reopening.open().await?;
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
    unheld: Unheld<AdminRequest<AdministerRealm>, Document<RealmDocument>>,
) -> Result<Json<ImportReport>, AdminError> {
    let (Document(document), reopening) = unheld.split();
    let Params(options): Params<ImportOptions> = reopening.extract().await?;
    let document = prepared(document, options.run(), reopening.state.hashing()).await?;
    let request = reopening.open().await?;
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
