use axum::Json;
use axum::http::StatusCode;
use kc_model::{AdminResource, User, Username};
use schemars::JsonSchema;
use serde::Deserialize;

use super::realms::realm_path;
use super::{realm_route, tenant_route};
use crate::api::{Api, DOCUMENTS, Doc, get, post};
use crate::error::AdminError;
use crate::extract::{Document, Params};
use crate::negotiation::{Accepted, Formatted};
use crate::paging::{CursorPage, CursorParams, Keyset, LISTING, cursor};
use crate::request::{
    AdminRequest, AdministerRealm, Change, ManageRealms, TenantRequest, TransferRealm,
};
use crate::transfer::{
    Contents, ExportOptions, ImportPolicy, ImportReport, ImportRun, ImportStrategy, Pruning,
    RealmDocument, Run, Secrets, UserContents, UserDocument, UserExporter, Users, export_realm,
    import_into, import_new, users_after, within_one_import,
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
    /// Delete the client scopes, realm roles, clients, client roles, groups, policies,
    /// permissions and components earlier imports created and the document leaves out.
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
    /// identity providers and the secret settings of components in plain text.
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
                .body_in::<RealmDocument>(DOCUMENTS)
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
                .body_in::<RealmDocument>(DOCUMENTS)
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
                .ok_in::<RealmDocument>(DOCUMENTS),
            ),
        )
        .route(
            &realm_route(&[segment::DOCUMENT, segment::USERS]),
            get(
                export_users,
                Doc::new(
                    "One page of the realm's local users as user documents, by username; a page \
                     may hold fewer users than max",
                )
                .query::<UserExportParams>()
                .query::<CursorParams>()
                .ok_in::<CursorPage<UserDocument>>(DOCUMENTS),
            ),
        )
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct UserExportParams {
    /// Include the hashes of the users' passwords.
    #[serde(default)]
    secrets: bool,
}

/// The realm's local users after the cursor, as the realm's document would show them; the cursor
/// continues after the last user read, which may be one the document leaves out.
async fn export_users(
    request: AdminRequest<TransferRealm>,
    Params(params): Params<UserExportParams>,
    Params(page): Params<CursorParams>,
    Accepted(format): Accepted,
) -> Result<Formatted<CursorPage<UserDocument>>, AdminError> {
    if params.secrets {
        request.only_realm_admins()?;
    }
    let keyset: Keyset<Username> = page.keyset(LISTING)?;
    let secrets = if params.secrets {
        Secrets::Included
    } else {
        Secrets::Omitted
    };
    let tx = request.tx.as_ref();
    let realm = &request.realm;
    let administration = request
        .state
        .tenancy()
        .administration(&request.tenant.name, &realm.name);
    let options = ExportOptions {
        users: Users::Omitted,
        secrets,
    };
    let contents = Contents::load(tx, realm.clone(), administration, options).await?;
    let read = users_after(tx, realm.context(), keyset.after.clone(), keyset.probe()).await?;
    let more = read.len() > keyset.max();
    let read: Vec<User> = read.into_iter().take(keyset.max()).collect();
    let next = read
        .last()
        .filter(|_| more)
        .map(|user| cursor(&user.username))
        .transpose()?;
    let users = UserContents::of_local(tx, realm.context(), read, secrets).await?;
    let exporter = UserExporter::of(&contents);
    let items = users.iter().map(|user| exporter.document(user)).collect();
    request.close().await?;
    Ok(Formatted(
        format,
        CursorPage {
            items,
            cursor: next,
        },
    ))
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
async fn import(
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

/// What the realm holds as a document another realm can import.
async fn export_document(
    request: AdminRequest<TransferRealm>,
    Params(params): Params<ExportParams>,
    Accepted(format): Accepted,
) -> Result<Formatted<RealmDocument>, AdminError> {
    if params.secrets {
        request.only_realm_admins()?;
    }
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
