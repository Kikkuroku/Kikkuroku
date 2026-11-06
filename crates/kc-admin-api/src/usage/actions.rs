use std::sync::Arc;

use kc_authn::RequiredActions;
use kc_model::validation::{Refused, validated};
use kc_model::{Invalid, ProviderId, StringMap};

use super::RealmInstallations;
use crate::components::InspectedComponent;
use crate::error::AdminError;
use crate::vocabulary::{field, point};

impl RealmInstallations<'_> {
    /// The component of the realm's installation `provider` performing required actions,
    /// unless the server `offered` it.
    pub(crate) async fn action(
        self,
        offered: &RequiredActions,
        provider: &ProviderId,
    ) -> Result<Option<Arc<dyn InspectedComponent>>, AdminError> {
        if offered.ids().any(|id| id == provider) {
            return Ok(None);
        }
        self.implementing(provider, point::REQUIRED_ACTION).await
    }
}

/// Refuses `config` (at `config`) unless `component`'s usage schema takes it.
pub(crate) fn usage(
    component: &dyn InspectedComponent,
    config: &StringMap,
) -> Result<(), AdminError> {
    let refusal = component
        .check_usage(config)
        .err()
        .map(|reason| Refused::new(field::CONFIG, Invalid::Malformed { reason }));
    validated((), refusal).map_err(AdminError::validation)
}
