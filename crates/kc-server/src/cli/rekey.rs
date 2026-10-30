//! Moving the stored secrets onto the current keys.

use std::fmt;

use clap::Args;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{Tenant, TenantName};
use kc_storage::{DataKeyRotation, Page, Rekeyed, Store};
use serde::Serialize;

use super::{BoxError, print};
use crate::{ServerConfig, open_storage};

#[derive(Debug, Args)]
pub(super) struct RekeyArgs {
    /// The tenant, by name; without it every tenant.
    #[arg(long)]
    tenant: Option<String>,
    /// Add a data key to each tenant first, so it seals from now on.
    #[arg(long)]
    rotate_data_keys: bool,
}

/// What rekeying did to one tenant.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    tenant: TenantName,
    rewrapped_data_keys: u64,
    added_data_key: Option<u32>,
    resealed_values: u64,
}

impl Report {
    fn of(tenant: Tenant, rekeyed: Rekeyed) -> Self {
        Self {
            tenant: tenant.name,
            rewrapped_data_keys: rekeyed.rewrapped,
            added_data_key: rekeyed.added,
            resealed_values: rekeyed.resealed,
        }
    }
}

/// Rekeys the tenants `args` names, then prints what it did to each.
pub(super) async fn rekey(config: ServerConfig, args: RekeyArgs) -> Result<(), BoxError> {
    let storage = open_storage(&config.storage, config.cache).await?;
    let rekeying = storage.rekeying.ok_or(Unsealed)?;
    let rotation = if args.rotate_data_keys {
        DataKeyRotation::Rotate
    } else {
        DataKeyRotation::Keep
    };
    let tenants = tenants(storage.store.as_ref(), args.tenant.as_deref()).await?;
    let reports: Vec<Report> = stream::iter(tenants)
        .then(|tenant| {
            let rekeying = &rekeying;
            async move {
                let rekeyed = rekeying.rekey(tenant.id, rotation).await?;
                Ok::<_, BoxError>(Report::of(tenant, rekeyed))
            }
        })
        .try_collect()
        .await?;
    print(&reports).await
}

/// The tenant called `name`, or every tenant without one.
async fn tenants(store: &dyn Store, name: Option<&str>) -> Result<Vec<Tenant>, BoxError> {
    let sys = store.begin_system().await?;
    let tenants = match name {
        Some(name) => {
            let name = TenantName::parse(name)?;
            let tenant = sys
                .tenants()
                .get_by_name(&name)
                .await?
                .ok_or_else(|| UnknownTenant(name.clone()))?;
            vec![tenant]
        }
        None => sys.tenants().list(Page::ALL).await?,
    };
    sys.rollback().await?;
    Ok(tenants)
}

/// The storage seals no secrets.
#[derive(Debug)]
struct Unsealed;

impl fmt::Display for Unsealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the storage seals no secrets: configure storage.encryption for PostgreSQL")
    }
}

impl std::error::Error for Unsealed {}

/// No tenant has the name asked for.
#[derive(Debug)]
struct UnknownTenant(TenantName);

impl fmt::Display for UnknownTenant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "no tenant is called {}", self.0)
    }
}

impl std::error::Error for UnknownTenant {}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_model::TenantId;
    use kc_storage_memory::MemoryStore;

    use super::*;

    const ACME: &str = "acme";

    #[tokio::test]
    async fn storage_that_seals_nothing_is_not_rekeyed() {
        let args = RekeyArgs {
            tenant: None,
            rotate_data_keys: true,
        };
        let error = rekey(ServerConfig::default(), args).await.unwrap_err();
        assert!(error.is::<Unsealed>(), "{error}");
    }

    #[tokio::test]
    async fn one_tenant_by_name_or_every_tenant() {
        let store = MemoryStore::new();
        let sys = store.begin_system().await.unwrap();
        let acme = sys
            .tenants()
            .create(Tenant::new(
                TenantId::generate(),
                TenantName::parse(ACME).unwrap(),
                Utc::now(),
            ))
            .await
            .unwrap();
        sys.commit().await.unwrap();

        assert_eq!(
            tenants(&store, Some(ACME)).await.unwrap(),
            std::slice::from_ref(&acme)
        );
        assert_eq!(tenants(&store, None).await.unwrap(), [acme]);
        let missing = tenants(&store, Some("globex")).await.unwrap_err();
        assert!(missing.is::<UnknownTenant>(), "{missing}");
    }
}
