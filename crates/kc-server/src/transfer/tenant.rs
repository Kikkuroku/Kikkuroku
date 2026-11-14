use futures::{TryStreamExt, stream};
use kc_admin_api::transfer::{
    RealmDocument, Run, TenantDocument, TenantImport, USERS_PER_IMPORT, import_tenant,
};
use kc_crypto::PasswordHashing;
use kc_model::Timestamp;
use kc_storage::Store;

use crate::config::ServerConfig;

use super::error::TransferError;
use super::import::{import_document, import_once};
use super::providers::ImportProviders;
use super::{ImportMode, Outcome};

/// Imports the realms of `document`: into its tenant realm by realm, as `mode` says, when the
/// tenant exists; otherwise creates the tenant with their configuration, then imports their
/// users in batches.
pub async fn import_tenant_document(
    store: &dyn Store,
    config: &ServerConfig,
    document: &TenantDocument,
    mode: ImportMode,
    providers: &ImportProviders,
    now: Timestamp,
) -> Result<Vec<Outcome>, TransferError> {
    let name = document.tenant.name.as_str();
    let system = store.begin_system().await?;
    let existing = system.tenants().get_by_name(&document.tenant.name).await?;
    system.rollback().await?;
    if existing.is_some() {
        return stream::iter(document.realms.iter().map(Ok))
            .and_then(|realm| Box::pin(import_document(store, name, realm, mode, providers, now)))
            .try_collect()
            .await;
    }
    if mode.run == Run::DryRun {
        return Err(TransferError::DryRunOfNewTenant(name.to_owned()));
    }
    let (configurations, batches): (Vec<RealmDocument>, Vec<Vec<RealmDocument>>) = document
        .realms
        .iter()
        .map(|realm| realm.in_batches(USERS_PER_IMPORT))
        .unzip();
    let configured = TenantDocument {
        realms: configurations,
        ..document.clone()
    };
    let import = TenantImport {
        strategy: mode.strategy,
        hashing: PasswordHashing::default(),
        verifiers: &providers.verifiers,
        presets: &providers.presets,
        validators: &providers.validators,
        default_limits: providers.default_limits,
        components: providers.components.as_ref(),
        scanner: providers.scanner.as_deref(),
        now,
    };
    let tenancy = crate::admin::tenancy(config);
    let (tenant, report) = Box::pin(import_tenant(store, &tenancy, &configured, import)).await?;
    let tenant = &tenant;
    stream::iter(report.realms.into_iter().zip(batches).map(Ok))
        .and_then(|(report, batches)| async move {
            stream::iter(batches.iter().map(Ok))
                .try_fold(report, |report, batch| async move {
                    match Box::pin(import_once(
                        store,
                        tenant,
                        batch,
                        mode.for_users(),
                        providers,
                        now,
                    ))
                    .await?
                    {
                        Outcome::Imported(next) => Ok(report.followed_by(next)),
                        Outcome::Skipped(_) => Ok(report),
                    }
                })
                .await
                .map(Outcome::Imported)
        })
        .try_collect()
        .await
}
