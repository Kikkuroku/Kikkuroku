use axum::Json;
use axum::http::StatusCode;
use kc_core::{RealmBlueprint, create_realm, default_keys};
use kc_model::{AdminResource, Realm, RealmId};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realms::realm_path;
use super::{realm_route, tenant_route};
use crate::api::{Api, Doc, post};
use crate::error::{AdminError, FieldError};
use crate::extract::{Body, Params};
use crate::request::{AdminRequest, Change, ImportIntoRealm, ManageRealms, TenantRequest};
use crate::transfer::{
    ImportPolicy, ImportReport, ImportStrategy, Pruning, RealmDocument, Snapshot, Target, apply,
    plan,
};
use crate::vocabulary::{document as member, segment, separator, tag};

const NAME_REQUIRED: &str = "an imported realm needs a name";

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct NewRealmOptions {
    #[serde(default)]
    strategy: ImportStrategy,
    /// Plan the import without keeping anything.
    #[serde(default)]
    dry_run: bool,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct ImportOptions {
    #[serde(default)]
    strategy: ImportStrategy,
    /// Delete the client scopes, realm roles, clients, client roles and groups earlier imports
    /// created and the document leaves out.
    #[serde(default)]
    prune: bool,
    /// Plan the import without keeping anything.
    #[serde(default)]
    dry_run: bool,
}

impl ImportOptions {
    fn policy(&self) -> ImportPolicy {
        ImportPolicy {
            strategy: self.strategy,
            pruning: if self.prune {
                Pruning::DeleteImported
            } else {
                Pruning::Keep
            },
        }
    }
}

pub(super) fn routes() -> Api {
    Api::new(tag::REALMS)
        .route(
            &tenant_route(&[segment::REALM_IMPORTS]),
            post(
                import_realm,
                Doc::new(
                    "Create a realm from a realm document in one transaction; a dry run keeps \
                     nothing",
                )
                .query::<NewRealmOptions>()
                .body::<RealmDocument>()
                .created::<ImportReport>()
                .ok::<ImportReport>(),
            ),
        )
        .route(
            &realm_route(&[segment::IMPORTS]),
            post(
                import,
                Doc::new(
                    "Import a realm document into the realm in one transaction; a dry run keeps \
                     nothing",
                )
                .query::<ImportOptions>()
                .body::<RealmDocument>()
                .ok::<ImportReport>(),
            ),
        )
}

/// A new realm from the blueprint, filled with what `document` holds, in one transaction: either
/// everything is created or nothing is. The document's entities that the blueprint created
/// already are refused, skipped or overwritten by the strategy.
async fn import_realm(
    request: TenantRequest<ManageRealms>,
    Params(options): Params<NewRealmOptions>,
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
    let snapshot = Snapshot::load(request.tx.as_ref(), created, &document).await?;
    let policy = ImportPolicy {
        strategy: options.strategy,
        pruning: Pruning::Keep,
    };
    let planned = plan(&document, &snapshot, policy, request.now)?;
    let report = ImportReport::of(&planned, options.dry_run);
    if options.dry_run {
        request.close().await?;
        return Ok((StatusCode::OK, Json(report)));
    }
    let target = Target {
        tx: request.tx.as_ref(),
        realm: &planned.realm,
        hashing: request.state.hashing(),
        now: request.now,
    };
    apply(&target, planned.steps).await?;
    let change = Change::create(AdminResource::Realm, &realm_path(&planned.realm.name))
        .with_representation(&report.realm);
    request.commit([change]).await?;
    Ok((StatusCode::CREATED, Json(report)))
}

/// Writes what `document` holds into the realm in one transaction. The document's entities the
/// realm holds are refused, skipped or overwritten by the strategy, and pruning deletes what
/// earlier imports created and the document leaves out.
async fn import(
    request: AdminRequest<ImportIntoRealm>,
    Params(options): Params<ImportOptions>,
    Body(document): Body<RealmDocument>,
) -> Result<Json<ImportReport>, AdminError> {
    let snapshot = Snapshot::load(request.tx.as_ref(), request.realm.clone(), &document).await?;
    let planned = plan(&document, &snapshot, options.policy(), request.now)?;
    let report = ImportReport::of(&planned, options.dry_run);
    if options.dry_run || planned.steps.is_empty() {
        request.close().await?;
        return Ok(Json(report));
    }
    let target = Target {
        tx: request.tx.as_ref(),
        realm: &planned.realm,
        hashing: request.state.hashing(),
        now: request.now,
    };
    apply(&target, planned.steps).await?;
    let change =
        Change::action(AdminResource::Realm, &[segment::IMPORTS]).with_representation(&report);
    request.with_realm(planned.realm).commit([change]).await?;
    Ok(Json(report))
}
