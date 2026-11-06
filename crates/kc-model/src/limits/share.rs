use std::num::NonZeroU64;

use super::{Limit, TenantLimits};

/// How much of the realms' component runtime a tenant may take on each instance; `None` leaves
/// the runtime's own limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ComponentShare {
    /// Calls of its components running at once.
    pub concurrency: Option<NonZeroU64>,
    /// CPU time of each call, in milliseconds.
    pub cpu_millis: Option<NonZeroU64>,
    /// Memory of each instance, in MiB.
    pub memory_mib: Option<NonZeroU64>,
}

impl TenantLimits {
    /// The share of the components' runtime among these limits; unset parts are unlimited.
    #[must_use]
    pub fn component_share(&self) -> ComponentShare {
        ComponentShare {
            concurrency: Limit::bound(self.extension_concurrency),
            cpu_millis: Limit::bound(self.extension_cpu_millis),
            memory_mib: Limit::bound(self.extension_memory_mib),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_share_takes_the_bounds_that_are_set() {
        let limits: TenantLimits = serde_json::from_value(serde_json::json!({
            "extension_concurrency": 2,
            "extension_cpu_millis": "unlimited",
            "extension_memory_mib": 8,
        }))
        .unwrap();
        assert_eq!(
            limits.component_share(),
            ComponentShare {
                concurrency: NonZeroU64::new(2),
                cpu_millis: None,
                memory_mib: NonZeroU64::new(8),
            }
        );
        assert_eq!(
            TenantLimits::default().component_share(),
            ComponentShare::default()
        );
        assert!(
            serde_json::from_value::<TenantLimits>(serde_json::json!({"extension_concurrency": 0}))
                .is_err(),
            "no calls at all is no share"
        );
    }
}
