//! Imports and exports as whole operations within a caller's transaction, shared by the admin
//! endpoints and the server's command line.

use std::collections::BTreeSet;
use std::fmt;

use futures::{StreamExt, stream};
use kc_broker::Presets;
use kc_core::user_profile::ValidatorRegistry;
use kc_core::{Administration, RealmBlueprint, create_realm, default_keys};
use kc_crypto::{HashVerifiers, PasswordHashing};
use kc_model::validation::{Refused, both, validated};
use kc_model::{FieldPath, Invalid, Quota, Quotas, Realm, RealmId, TenantContext, Timestamp};
use kc_storage::TenantTransaction;

use super::ImportReport;
use super::apply::{Target, apply};
use super::components::install;
use super::document::RealmDocument;
use super::export::{Contents, ExportOptions, export};
use super::plan::{
    ImportPolicy, ImportStrategy, Plan, Pruning, Step, component_uses, imported_target, plan,
    representation,
};
use super::snapshot::Snapshot;
use crate::components::RealmComponents;
use crate::error::AdminError;
use crate::quota::admit;
use crate::usage::RealmInstallations;
use crate::vocabulary::document as member;

/// Whether an import writes what it plans.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Run {
    #[default]
    Write,
    /// Plan only; the caller rolls the transaction back.
    DryRun,
}

/// What an import did, or would do.
#[derive(Debug, Clone)]
pub struct Imported {
    pub report: ImportReport,
    /// The realm as the import leaves it.
    pub realm: Realm,
    /// Whether anything was written, so the caller has something to commit.
    pub changed: bool,
}

/// How an import is performed besides what it imports.
#[derive(Clone, Copy)]
pub struct ImportRun<'a> {
    pub run: Run,
    pub hashing: PasswordHashing,
    /// What imported password hashes and previous passwords are checked with.
    pub verifiers: &'a HashVerifiers,
    /// What identity providers configured from presets become.
    pub presets: &'a Presets,
    /// Validate the users' profiles, custom validators included.
    pub validators: &'a ValidatorRegistry,
    /// What the tenant may hold; what the import creates beyond them is refused, on dry runs
    /// too.
    pub quotas: Quotas,
    /// What compiles the modules of the document's WebAssembly components.
    pub components: &'a dyn RealmComponents,
    pub now: Timestamp,
}

impl fmt::Debug for ImportRun<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(stringify!(ImportRun))
            .field(stringify!(run), &self.run)
            .field(stringify!(quotas), &self.quotas)
            .field(stringify!(now), &self.now)
            .finish_non_exhaustive()
    }
}

/// Writes what `document` holds into `realm` within `tx`: its WebAssembly components first, so
/// that the realm's validators among them check the users' profiles and the mappers it writes
/// are checked against the installations they name.
pub async fn import_into(
    tx: &dyn TenantTransaction,
    realm: Realm,
    document: &RealmDocument,
    policy: ImportPolicy,
    run: ImportRun<'_>,
) -> Result<Imported, AdminError> {
    let installed = Box::pin(install(tx, realm.context(), document, policy, run)).await?;
    let snapshot = Snapshot::load(tx, realm, document).await?;
    let installations = RealmInstallations {
        tx,
        realm: snapshot.realm.context(),
        components: run.components,
    };
    let uses = installations
        .refusals(component_uses(document, &snapshot, policy.strategy))
        .await?;
    let validators = checked_users(tx, &snapshot.realm, document, run.validators, run.now).await;
    let planned = plan(
        document,
        &snapshot,
        policy,
        run.presets,
        &validators,
        run.verifiers,
        run.now,
    );
    let ((), planned) = both(validated((), uses), planned)?;
    let imported = performed(tx, planned, run).await?;
    Ok(Imported {
        report: ImportReport {
            entries: installed.entries.followed_by(imported.report.entries),
            ..imported.report
        },
        changed: imported.changed || (run.run == Run::Write && installed.writes),
        ..imported
    })
}

/// `validators` with the verdicts of their awaited ones on the profiles of `document`'s users,
/// which planning checks.
async fn checked_users(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    document: &RealmDocument,
    validators: &ValidatorRegistry,
    now: Timestamp,
) -> ValidatorRegistry {
    if !validators.awaits_any() {
        return validators.clone();
    }
    let unlocked = BTreeSet::new();
    let unlocked = &unlocked;
    stream::iter(&document.users)
        .fold(validators.clone(), |checked, user| async move {
            representation(user)
                .checked(
                    tx,
                    imported_target(realm, user, now),
                    realm,
                    (&checked, unlocked),
                )
                .await
        })
        .await
}

/// Creates the realm `document` names within the tenant `tenant` from the blueprint, filled
/// with what the document holds. The blueprint's entities the document names are refused,
/// skipped or overwritten by `strategy`.
pub async fn import_new(
    tx: &dyn TenantTransaction,
    tenant: TenantContext,
    document: &RealmDocument,
    strategy: ImportStrategy,
    run: ImportRun<'_>,
) -> Result<Imported, AdminError> {
    let name = document.realm.name.clone().ok_or_else(|| {
        let at = FieldPath::member(member::REALM).at(member::NAME);
        AdminError::validation(vec![Refused::new(at, Invalid::Required)])
    })?;
    admit(tx, run.quotas, Quota::Realms, 1).await?;
    let id = RealmId::generate();
    let realm = document
        .realm
        .clone()
        .apply(Realm::new(id, tenant, name))
        .map_err(|errors| {
            AdminError::validation(
                errors
                    .into_iter()
                    .map(|error| error.within(member::REALM))
                    .collect(),
            )
        })?;
    let keys = default_keys(tenant.realm(id), run.now).await?;
    let created = create_realm(tx, RealmBlueprint::new(realm), keys).await?;
    let policy = ImportPolicy {
        strategy,
        pruning: Pruning::Keep,
    };
    let imported = import_into(tx, created, document, policy, run).await?;
    Ok(Imported {
        changed: run.run == Run::Write,
        ..imported
    })
}

/// Performs `planned` unless the run is dry.
async fn performed(
    tx: &dyn TenantTransaction,
    planned: Plan,
    run: ImportRun<'_>,
) -> Result<Imported, AdminError> {
    admit(
        tx,
        run.quotas,
        Quota::Clients,
        created(&planned, Quota::Clients),
    )
    .await?;
    admit(
        tx,
        run.quotas,
        Quota::Users,
        created(&planned, Quota::Users),
    )
    .await?;
    let report = ImportReport::of(&planned, run.run == Run::DryRun);
    let changed = run.run == Run::Write && !planned.steps.is_empty();
    if changed {
        let target = Target {
            tx,
            realm: &planned.realm,
            hashing: run.hashing,
            verifiers: run.verifiers,
            now: run.now,
        };
        apply(&target, planned.steps).await?;
    }
    Ok(Imported {
        report,
        realm: planned.realm,
        changed,
    })
}

/// How many of `quota` `planned` creates.
fn created(planned: &Plan, quota: Quota) -> u64 {
    let creates = |step: &&Step| match (quota, step) {
        (Quota::Clients, Step::CreateClient(_)) => true,
        (Quota::Users, Step::CreateUser(user)) => !user.is_service_account(),
        _ => false,
    };
    u64::try_from(planned.steps.iter().filter(creates).count()).unwrap_or(u64::MAX)
}

/// What `realm` holds as a document another realm can import.
pub async fn export_realm(
    tx: &dyn TenantTransaction,
    realm: Realm,
    administration: Administration,
    options: ExportOptions,
) -> Result<RealmDocument, AdminError> {
    let contents = Contents::load(tx, realm, administration, options).await?;
    export(&contents, options).map_err(|dangling| AdminError::conflict(&dangling))
}
