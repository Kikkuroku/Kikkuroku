//! Whole tenants as documents, for moving tenants between installations: the tenant's settings
//! and every realm's document.

use kc_core::malware::MalwareScanner;
use kc_core::user_profile::ValidatorRegistry;
use std::collections::BTreeMap;
use std::fmt;

use futures::{StreamExt, TryStreamExt, stream};
use kc_broker::Presets;
use kc_core::{RealmBlueprint, TenantProvisioning, default_keys, provision};
use kc_crypto::{HashVerifiers, PasswordHashing};
use kc_model::validation::{FieldPath, Refusals, Refused, within};
use kc_model::{Invalid, Realm, RealmId, RealmName, Tenant, TenantId, TenantLimits, Timestamp};
use kc_storage::{Store, TenantTransaction};
use schemars::JsonSchema;
use serde::Serialize;

use super::ImportReport;
use super::document::{FormatVersion, RealmDocument, TenantDocument};
use super::export::ExportOptions;
use super::plan::{ImportPolicy, ImportStrategy, Pruning};
use super::run::{ImportRun, Run, export_realm, import_into, import_new};
use crate::components::RealmComponents;
use crate::error::AdminError;
use crate::representation::TenantRepresentation;
use crate::state::Tenancy;
use crate::vocabulary::document as member;

/// What a tenant import did.
#[derive(Debug, Clone, Serialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TenantImportReport {
    pub tenant: TenantRepresentation,
    /// What each realm's import did, in the order of the document.
    pub realms: Vec<ImportReport>,
}

/// How a tenant import is performed besides what it imports.
#[derive(Clone, Copy)]
pub struct TenantImport<'a> {
    /// What happens to the blueprint's entities the realm documents name.
    pub strategy: ImportStrategy,
    pub hashing: PasswordHashing,
    /// What imported password hashes and previous passwords are checked with.
    pub verifiers: &'a HashVerifiers,
    /// What identity providers configured from presets become.
    pub presets: &'a Presets,
    /// Validate the users' profiles, custom validators included.
    pub validators: &'a ValidatorRegistry,
    /// The limits of a tenant whose document sets none of its own.
    pub default_limits: TenantLimits,
    /// What compiles the modules of the realms' WebAssembly components.
    pub components: &'a dyn RealmComponents,
    /// What the modules the import writes are scanned with; none leaves them unscanned.
    pub scanner: Option<&'a dyn MalwareScanner>,
    pub now: Timestamp,
}

impl fmt::Debug for TenantImport<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(stringify!(TenantImport))
            .field(stringify!(strategy), &self.strategy)
            .field(stringify!(default_limits), &self.default_limits)
            .field(stringify!(now), &self.now)
            .finish_non_exhaustive()
    }
}

/// What `tenant` holds as a document another installation can import: its settings and every
/// realm, by name.
pub async fn export_tenant(
    store: &dyn Store,
    tenancy: &dyn Tenancy,
    tenant: &Tenant,
    options: ExportOptions,
) -> Result<TenantDocument, AdminError> {
    let tx = store.begin(tenant.context()).await?;
    let realms = exported_realms(tx.as_ref(), tenancy, tenant, options).await;
    tx.rollback().await?;
    Ok(TenantDocument {
        schema: None,
        version: FormatVersion::V1,
        tenant: TenantRepresentation {
            id: None,
            created_at: None,
            ..TenantRepresentation::from(tenant)
        },
        realms: realms?,
    })
}

async fn exported_realms(
    tx: &dyn TenantTransaction,
    tenancy: &dyn Tenancy,
    tenant: &Tenant,
    options: ExportOptions,
) -> Result<Vec<RealmDocument>, AdminError> {
    let realms: BTreeMap<RealmName, Realm> = tx
        .realms()
        .list()
        .await?
        .into_iter()
        .map(|realm| (realm.name.clone(), realm))
        .collect();
    stream::iter(realms.into_values().map(Ok))
        .and_then(|realm| async move {
            let administration = tenancy.administration(&tenant.name, &realm.name);
            export_realm(tx, realm, administration, options).await
        })
        .try_collect()
        .await
}

/// Creates the tenant `document` describes with its realms: the admin realm from the blueprint
/// as provisioning creates it, and every other realm as a new realm, each filled with what its
/// document holds. Provisioning commits the tenant before the realms are filled in one
/// transaction; when that fails, the tenant is deleted again.
pub async fn import_tenant(
    store: &dyn Store,
    tenancy: &dyn Tenancy,
    document: &TenantDocument,
    import: TenantImport<'_>,
) -> Result<(Tenant, TenantImportReport), AdminError> {
    let tenant = new_tenant(tenancy, document, import.now)?;
    let names = realm_names(document)?;
    let admin_name = tenancy.admin_realm();
    let admin_at = names.iter().position(|name| name == admin_name);
    let admin = Realm::new(RealmId::generate(), tenant.context(), admin_name.clone());
    let admin = match admin_at.and_then(|index| Some((index, document.realms.get(index)?))) {
        Some((index, found)) => found
            .realm
            .clone()
            .apply(admin)
            .map_err(|errors| AdminError::validation(within(&realm_at(index), errors)))?,
        None => admin,
    };
    let provisioning = TenantProvisioning {
        keys: default_keys(admin.context(), import.now).await?,
        realm: RealmBlueprint::administering(
            admin,
            tenancy.administration(&tenant.name, admin_name),
        )
        .with_admin_ui(&tenancy.admin_ui()),
        admin: None,
        tenant,
    };
    let (tenant, admin) = provision(store, provisioning).await?;
    match Box::pin(filled(store, &tenant, &admin, document, import)).await {
        Ok(realms) => {
            let report = TenantImportReport {
                tenant: TenantRepresentation::from(&tenant),
                realms,
            };
            Ok((tenant, report))
        }
        Err(error) => {
            let sys = store.begin_system().await?;
            sys.tenants().delete(tenant.id).await?;
            sys.commit().await?;
            Err(error)
        }
    }
}

/// The tenant `document` describes, unless it names domains the server answers itself.
fn new_tenant(
    tenancy: &dyn Tenancy,
    document: &TenantDocument,
    now: Timestamp,
) -> Result<Tenant, AdminError> {
    let at = FieldPath::member(member::TENANT);
    let base = Tenant::new(TenantId::generate(), document.tenant.name.clone(), now);
    let tenant = TenantRepresentation {
        id: None,
        created_at: None,
        ..document.tenant.clone()
    }
    .apply(base)
    .map_err(|errors| AdminError::validation(within(&at, errors)))?;
    let reserved: Vec<String> = tenant
        .domains
        .hosts()
        .filter(|domain| tenancy.reserves(domain))
        .map(ToString::to_string)
        .collect();
    if reserved.is_empty() {
        Ok(tenant)
    } else {
        Err(AdminError::validation(vec![
            Refused::new(at.at(member::DOMAINS), Invalid::Reserved).with_parameters(reserved),
        ]))
    }
}

/// The name of each realm document, or an error for every unnamed or repeated one.
fn realm_names(document: &TenantDocument) -> Result<Vec<RealmName>, AdminError> {
    let named: Vec<Option<&RealmName>> = document
        .realms
        .iter()
        .map(|realm| realm.realm.name.as_ref())
        .collect();
    let refusals: Refusals = named
        .iter()
        .enumerate()
        .filter_map(|(index, name)| {
            let at = realm_at(index).at(member::REALM).at(member::NAME);
            match name {
                None => Some(Refused::new(at, Invalid::Required)),
                Some(name)
                    if named
                        .iter()
                        .take(index)
                        .any(|earlier| *earlier == Some(name)) =>
                {
                    Some(Refused::new(at, Invalid::Duplicate))
                }
                Some(_) => None,
            }
        })
        .collect();
    if refusals.is_empty() {
        Ok(named.into_iter().flatten().cloned().collect())
    } else {
        Err(AdminError::validation(refusals))
    }
}

fn realm_at(index: usize) -> FieldPath {
    FieldPath::member(member::REALMS).index(index)
}

/// Fills the realms of the provisioned `tenant` in one transaction: `admin` with the document
/// naming it, new realms with the others.
async fn filled(
    store: &dyn Store,
    tenant: &Tenant,
    admin: &Realm,
    document: &TenantDocument,
    import: TenantImport<'_>,
) -> Result<Vec<ImportReport>, AdminError> {
    let run = ImportRun {
        run: Run::Write,
        hashing: import.hashing,
        verifiers: import.verifiers,
        presets: import.presets,
        validators: import.validators,
        quotas: tenant.limits.over(import.default_limits).quotas(),
        components: import.components,
        scanner: import.scanner,
        now: import.now,
    };
    let policy = ImportPolicy {
        strategy: import.strategy,
        pruning: Pruning::Keep,
    };
    let tx = store.begin(tenant.context()).await?;
    let open = tx.as_ref();
    let reports = stream::iter(document.realms.iter().enumerate())
        .then(|(index, realm)| async move {
            let imported = if realm.realm.name.as_ref() == Some(&admin.name) {
                Box::pin(import_into(open, admin.clone(), realm, policy, run)).await
            } else {
                Box::pin(import_new(
                    open,
                    tenant.context(),
                    realm,
                    import.strategy,
                    run,
                ))
                .await
            };
            imported
                .map(|imported| imported.report)
                .map_err(|error| error.within(&realm_at(index)))
        })
        .try_collect::<Vec<_>>()
        .await;
    match reports {
        Ok(reports) => {
            tx.commit().await?;
            Ok(reports)
        }
        Err(error) => {
            tx.rollback().await?;
            Err(error)
        }
    }
}
