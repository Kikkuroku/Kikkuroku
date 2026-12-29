use crate::bindings::idp_mapper::exports::kikkuroku::extension::idp_mapper::{
    Account, Mapping as IdentityMapping,
};
use crate::bindings::plugin::kikkuroku::extension::types::Failure;
use crate::bindings::profile_validator::exports::kikkuroku::extension::profile_validator::{
    ValueCheck, Violation,
};
use crate::bindings::protocol_mapper::exports::kikkuroku::extension::protocol_mapper::{
    Mapping, Token,
};
use crate::error::WasmResult;
use crate::runtime::Runtime;

use super::Component;
use super::run::{absent, instance, mapping_within, trapped};

impl Component {
    pub(crate) async fn map_claims(
        &self,
        runtime: &Runtime,
        tenant: &str,
        mapping: &Mapping,
    ) -> WasmResult<Result<Token, Failure>> {
        let indices = self
            .loaded
            .claims
            .as_ref()
            .ok_or_else(|| absent("protocol mapper"))?;
        mapping_within(runtime, async {
            let (mut store, instance) =
                instance(runtime, &self.loaded.pre, &self.name, tenant, None).await?;
            indices
                .load(&mut store, &instance)
                .map_err(|error| trapped(&error, &store))?
                .kikkuroku_extension_protocol_mapper()
                .call_map_claims(&mut store, mapping)
                .await
                .map_err(|error| trapped(&error, &store))
        })
        .await
    }

    pub(crate) async fn check_value(
        &self,
        runtime: &Runtime,
        tenant: &str,
        check: &ValueCheck,
    ) -> WasmResult<Result<Option<Violation>, Failure>> {
        let indices = self
            .loaded
            .values
            .as_ref()
            .ok_or_else(|| absent("profile validator"))?;
        mapping_within(runtime, async {
            let (mut store, instance) =
                instance(runtime, &self.loaded.pre, &self.name, tenant, None).await?;
            indices
                .load(&mut store, &instance)
                .map_err(|error| trapped(&error, &store))?
                .kikkuroku_extension_profile_validator()
                .call_check_value(&mut store, check)
                .await
                .map_err(|error| trapped(&error, &store))
        })
        .await
    }

    pub(crate) async fn map_identity(
        &self,
        runtime: &Runtime,
        tenant: &str,
        mapping: &IdentityMapping,
    ) -> WasmResult<Result<Account, Failure>> {
        let indices = self
            .loaded
            .identities
            .as_ref()
            .ok_or_else(|| absent("identity provider mapper"))?;
        mapping_within(runtime, async {
            let (mut store, instance) =
                instance(runtime, &self.loaded.pre, &self.name, tenant, None).await?;
            indices
                .load(&mut store, &instance)
                .map_err(|error| trapped(&error, &store))?
                .kikkuroku_extension_idp_mapper()
                .call_map_identity(&mut store, mapping)
                .await
                .map_err(|error| trapped(&error, &store))
        })
        .await
    }
}
