use futures::{TryStreamExt, stream};
use kc_admin_api::transfer::{
    ImportRun, RealmDocument, Run, USERS_PER_IMPORT, import_into, import_new,
};
use kc_crypto::PasswordHashing;
use kc_model::{Tenant, Timestamp};
use kc_storage::{Store, TenantTransaction};

use super::error::TransferError;
use super::providers::ImportProviders;
use super::{Existing, ImportMode, Outcome, tenant};

/// Imports `document` into the tenant `tenant_name` as `mode` says: in one transaction, or, with
/// more than [`USERS_PER_IMPORT`] users, its configuration in one and then its users in batches
/// of that size, each in its own; a failing batch stops the import and keeps the batches before
/// it. A dry run plans everything in one transaction.
pub async fn import_document(
    store: &dyn Store,
    tenant_name: &str,
    document: &RealmDocument,
    mode: ImportMode,
    providers: &ImportProviders,
    now: Timestamp,
) -> Result<Outcome, TransferError> {
    let tenant = tenant(store, tenant_name).await?;
    if mode.run == Run::DryRun || document.users.len() <= USERS_PER_IMPORT {
        return import_once(store, &tenant, document, mode, providers, now).await;
    }
    let (configuration, batches) = document.in_batches(USERS_PER_IMPORT);
    let report = match import_once(store, &tenant, &configuration, mode, providers, now).await? {
        Outcome::Imported(report) => report,
        skipped @ Outcome::Skipped(_) => return Ok(skipped),
    };
    let tenant = &tenant;
    stream::iter(batches.iter().map(Ok))
        .try_fold(report, |report, batch| async move {
            match import_once(store, tenant, batch, mode.for_users(), providers, now).await? {
                Outcome::Imported(next) => Ok(report.followed_by(next)),
                Outcome::Skipped(_) => Ok(report),
            }
        })
        .await
        .map(Outcome::Imported)
}

/// Imports `document` into `tenant` in one transaction, as `mode` says.
pub(super) async fn import_once(
    store: &dyn Store,
    tenant: &Tenant,
    document: &RealmDocument,
    mode: ImportMode,
    providers: &ImportProviders,
    now: Timestamp,
) -> Result<Outcome, TransferError> {
    let tx = store.begin(tenant.context()).await?;
    let outcome = imported(tx.as_ref(), tenant, document, mode, providers, now).await;
    match outcome {
        Ok((outcome, true)) => {
            tx.commit().await?;
            Ok(outcome)
        }
        Ok((outcome, false)) => {
            tx.rollback().await?;
            Ok(outcome)
        }
        Err(error) => {
            tx.rollback().await?;
            Err(error)
        }
    }
}

/// What importing `document` does within `tx`, and whether it wrote anything.
pub(super) async fn imported(
    tx: &dyn TenantTransaction,
    tenant: &Tenant,
    document: &RealmDocument,
    mode: ImportMode,
    providers: &ImportProviders,
    now: Timestamp,
) -> Result<(Outcome, bool), TransferError> {
    let run = ImportRun {
        run: mode.run,
        hashing: PasswordHashing::default(),
        verifiers: &providers.verifiers,
        presets: &providers.presets,
        validators: &providers.validators,
        quotas: tenant.limits.over(providers.default_limits).quotas(),
        components: providers.components.as_ref(),
        scanner: providers.scanner.as_deref(),
        now,
    };
    let existing = match &document.realm.name {
        Some(name) => tx.realms().get_by_name(name).await?,
        None => None,
    };
    let done = match (existing, mode.existing) {
        (Some(realm), Existing::Skip) => return Ok((Outcome::Skipped(realm.name), false)),
        (Some(realm), Existing::Import(policy)) => {
            Box::pin(import_into(tx, realm, document, policy, run)).await?
        }
        (None, _) => {
            Box::pin(import_new(
                tx,
                tenant.context(),
                document,
                mode.strategy,
                run,
            ))
            .await?
        }
    };
    Ok((Outcome::Imported(done.report), done.changed))
}
