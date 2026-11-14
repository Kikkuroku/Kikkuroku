use std::fmt;
use std::sync::Arc;

use kc_admin_api::components::{NoRealmComponents, RealmComponents};
use kc_broker::Presets;
use kc_core::malware::MalwareScanner;
use kc_core::user_profile::ValidatorRegistry;
use kc_crypto::HashVerifiers;
use kc_model::TenantLimits;

/// What imports build identity providers from, check user profiles with and count against.
#[derive(Clone)]
pub struct ImportProviders {
    pub presets: Presets,
    pub validators: ValidatorRegistry,
    /// What imported password hashes have to be checkable with.
    pub verifiers: HashVerifiers,
    /// The limits of tenants without their own.
    pub default_limits: TenantLimits,
    /// What compiles the modules of realms' WebAssembly components.
    pub components: Arc<dyn RealmComponents>,
    /// What the modules imports write are scanned with; none leaves them unscanned.
    pub scanner: Option<Arc<dyn MalwareScanner>>,
}

impl fmt::Debug for ImportProviders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct(stringify!(ImportProviders))
            .field(stringify!(presets), &self.presets)
            .field(stringify!(validators), &self.validators)
            .field(stringify!(verifiers), &self.verifiers)
            .field(stringify!(default_limits), &self.default_limits)
            .finish_non_exhaustive()
    }
}

impl Default for ImportProviders {
    /// The built-in presets, validators and password verifiers, and no realms' components.
    fn default() -> Self {
        Self {
            presets: Presets::built_in(),
            validators: ValidatorRegistry::new(),
            verifiers: HashVerifiers::built_in(),
            default_limits: TenantLimits::default(),
            components: Arc::new(NoRealmComponents),
            scanner: None,
        }
    }
}

impl ImportProviders {
    #[must_use]
    pub fn with_default_limits(self, default_limits: TenantLimits) -> Self {
        Self {
            default_limits,
            ..self
        }
    }

    #[must_use]
    pub fn with_scanner(self, scanner: Option<Arc<dyn MalwareScanner>>) -> Self {
        Self { scanner, ..self }
    }
}
