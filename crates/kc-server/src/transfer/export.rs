use kc_admin_api::Tenancy;
use kc_admin_api::transfer::{
    ExportOptions, RealmDocument, TenantDocument, export_realm, export_tenant,
};
use kc_model::RealmName;
use kc_storage::Store;

use crate::config::ServerConfig;

use super::error::TransferError;
use super::tenant;

/// The realm `realm` of the tenant `tenant_name` as a realm document.
pub async fn export_document(
    store: &dyn Store,
    config: &ServerConfig,
    tenant_name: &str,
    realm: &str,
    options: ExportOptions,
) -> Result<RealmDocument, TransferError> {
    let tenant = tenant(store, tenant_name).await?;
    let unknown = || TransferError::UnknownRealm(realm.to_owned());
    let name = RealmName::parse(realm).map_err(|_| unknown())?;
    let tx = store.begin(tenant.context()).await?;
    let found = tx.realms().get_by_name(&name).await?;
    let Some(found) = found else {
        tx.rollback().await?;
        return Err(unknown());
    };
    let administration = crate::admin::tenancy(config).administration(&tenant.name, &found.name);
    let document = export_realm(tx.as_ref(), found, administration, options).await;
    tx.rollback().await?;
    Ok(document?)
}

/// The tenant `tenant_name` with every realm as a tenant document.
pub async fn export_tenant_document(
    store: &dyn Store,
    config: &ServerConfig,
    tenant_name: &str,
    options: ExportOptions,
) -> Result<TenantDocument, TransferError> {
    let tenant = tenant(store, tenant_name).await?;
    let tenancy = crate::admin::tenancy(config);
    Ok(export_tenant(store, &tenancy, &tenant, options).await?)
}
