use axum::Json;
use axum::http::StatusCode;
use kc_model::AdminResource;
use schemars::JsonSchema;
use serde::Deserialize;

use super::realms::realm_path;
use super::{realm_route, tenant_route};
use crate::api::{Api, Doc, get, post};
use crate::error::AdminError;
use crate::extract::{Document, Params};
use crate::negotiation::{Accepted, Formatted};
use crate::request::{
    AdminRequest, AdministerRealm, Change, ManageRealms, TenantRequest, TransferRealm,
};
use crate::transfer::{
    ExportOptions, ImportPolicy, ImportReport, ImportRun, ImportStrategy, Pruning, RealmDocument,
    Run, Secrets, Users, export_realm, import_into, import_new,
};
use crate::vocabulary::{segment, tag};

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
    /// Delete the client scopes, realm roles, clients, client roles, groups, policies and
    /// permissions earlier imports created and the document leaves out.
    #[serde(default)]
    prune: bool,
    /// Plan the import without keeping anything.
    #[serde(default)]
    dry_run: bool,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct ExportParams {
    /// Include the realm's local users with their roles and group memberships.
    #[serde(default)]
    users: bool,
    /// Include the hashes of client secrets and, with users, of passwords, and the secrets of
    /// identity providers in plain text.
    #[serde(default)]
    secrets: bool,
}

impl ExportParams {
    pub(super) fn options(&self) -> ExportOptions {
        ExportOptions {
            users: if self.users {
                Users::Included
            } else {
                Users::Omitted
            },
            secrets: if self.secrets {
                Secrets::Included
            } else {
                Secrets::Omitted
            },
        }
    }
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
                .document_body::<RealmDocument>()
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
                .document_body::<RealmDocument>()
                .ok::<ImportReport>(),
            ),
        )
        .route(
            &realm_route(&[segment::DOCUMENT]),
            get(
                export_document,
                Doc::new(
                    "The realm as a realm document; the blueprint's entities only once changed",
                )
                .query::<ExportParams>()
                .document_ok::<RealmDocument>(),
            ),
        )
}

impl NewRealmOptions {
    fn run(&self) -> Run {
        if self.dry_run {
            Run::DryRun
        } else {
            Run::Write
        }
    }
}

impl ImportOptions {
    fn run(&self) -> Run {
        if self.dry_run {
            Run::DryRun
        } else {
            Run::Write
        }
    }
}

/// A new realm from the blueprint, filled with what `document` holds, in one transaction: either
/// everything is created or nothing is. The document's entities that the blueprint created
/// already are refused, skipped or overwritten by the strategy.
async fn import_realm(
    request: TenantRequest<ManageRealms>,
    Params(options): Params<NewRealmOptions>,
    Document(document): Document<RealmDocument>,
) -> Result<(StatusCode, Json<ImportReport>), AdminError> {
    let run = ImportRun {
        run: options.run(),
        hashing: request.state.hashing(),
        presets: request.state.presets(),
        now: request.now,
    };
    let imported = import_new(
        request.tx.as_ref(),
        request.tenant.context(),
        &document,
        options.strategy,
        run,
    )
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
async fn import(
    request: AdminRequest<AdministerRealm>,
    Params(options): Params<ImportOptions>,
    Document(document): Document<RealmDocument>,
) -> Result<Json<ImportReport>, AdminError> {
    let run = ImportRun {
        run: options.run(),
        hashing: request.state.hashing(),
        presets: request.state.presets(),
        now: request.now,
    };
    let imported = import_into(
        request.tx.as_ref(),
        request.realm.clone(),
        &document,
        options.policy(),
        run,
    )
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

/// What the realm holds as a document another realm can import.
async fn export_document(
    request: AdminRequest<TransferRealm>,
    Params(params): Params<ExportParams>,
    Accepted(format): Accepted,
) -> Result<Formatted<RealmDocument>, AdminError> {
    let administration = request
        .state
        .tenancy()
        .administration(&request.tenant.name, &request.realm.name);
    let document = export_realm(
        request.tx.as_ref(),
        request.realm.clone(),
        administration,
        params.options(),
    )
    .await?;
    request.close().await?;
    Ok(Formatted(format, document))
}
