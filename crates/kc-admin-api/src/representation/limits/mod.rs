mod kinds;

use kc_model::TenantLimits;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use self::kinds::{
    QuotaRepresentation, RateLimitRepresentation, RequestRateRepresentation, ShareRepresentation,
    Unlimited,
};

/// What a tenant may use where it differs from the server's defaults. Operators set it; every
/// instance applies a change with the tenant's next request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct LimitsRepresentation {
    /// Requests to its realms (protocol endpoints, logins, the account API) on each instance;
    /// unset: the server's default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realm_requests: Option<RateLimitRepresentation>,
    /// Requests to its realms from one client address (the /64 network of an IPv6 address) on
    /// each instance; unset: the server's default, else half of `realmRequests`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realm_requests_per_address: Option<RateLimitRepresentation>,
    /// Requests to its admin API on each instance; unset: the server's default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_requests: Option<RateLimitRepresentation>,
    /// Realms it may hold; unset: the server's default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realms: Option<QuotaRepresentation>,
    /// Clients it may hold across its realms, the realms' built-in clients included; unset: the
    /// server's default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clients: Option<QuotaRepresentation>,
    /// Users it may hold across its realms, service accounts not counted; unset: the server's
    /// default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub users: Option<QuotaRepresentation>,
    /// Components it may install across its realms; unset: the server's default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extensions: Option<QuotaRepresentation>,
    /// Bytes of component modules it may store across its realms; unset: the server's default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_module_bytes: Option<QuotaRepresentation>,
    /// Calls of its components running at once on each instance, at most the runtime's;
    /// unset: the server's default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_concurrency: Option<ShareRepresentation>,
    /// CPU milliseconds of each call of its components, at most the runtime's; unset: the
    /// server's default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_cpu_millis: Option<ShareRepresentation>,
    /// MiB of memory of each instance of its components, at most the runtime's; unset: the
    /// server's default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_memory_mib: Option<ShareRepresentation>,
}

impl From<&TenantLimits> for LimitsRepresentation {
    fn from(limits: &TenantLimits) -> Self {
        Self {
            realm_requests: limits.realm_requests.map(Into::into),
            realm_requests_per_address: limits.realm_requests_per_address.map(Into::into),
            admin_requests: limits.admin_requests.map(Into::into),
            realms: limits.realms.map(Into::into),
            clients: limits.clients.map(Into::into),
            users: limits.users.map(Into::into),
            extensions: limits.extensions.map(Into::into),
            extension_module_bytes: limits.extension_module_bytes.map(Into::into),
            extension_concurrency: limits.extension_concurrency.map(Into::into),
            extension_cpu_millis: limits.extension_cpu_millis.map(Into::into),
            extension_memory_mib: limits.extension_memory_mib.map(Into::into),
        }
    }
}

impl From<LimitsRepresentation> for TenantLimits {
    fn from(limits: LimitsRepresentation) -> Self {
        Self {
            realm_requests: limits.realm_requests.map(Into::into),
            realm_requests_per_address: limits.realm_requests_per_address.map(Into::into),
            admin_requests: limits.admin_requests.map(Into::into),
            realms: limits.realms.map(Into::into),
            clients: limits.clients.map(Into::into),
            users: limits.users.map(Into::into),
            extensions: limits.extensions.map(Into::into),
            extension_module_bytes: limits.extension_module_bytes.map(Into::into),
            extension_concurrency: limits.extension_concurrency.map(Into::into),
            extension_cpu_millis: limits.extension_cpu_millis.map(Into::into),
            extension_memory_mib: limits.extension_memory_mib.map(Into::into),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use kc_model::{Limit, RequestRate};

    use super::*;

    #[test]
    fn limits_are_written_in_camel_case_or_as_unlimited() {
        let limits: LimitsRepresentation = serde_json::from_value(serde_json::json!({
            "realmRequests": {"perSecond": 50, "burst": 100},
            "realmRequestsPerAddress": {"perSecond": 5, "burst": 10},
            "adminRequests": "unlimited",
            "realms": 3,
            "users": "unlimited",
        }))
        .unwrap();
        let model = TenantLimits::from(limits);
        assert_eq!(
            model.realm_requests,
            Some(Limit::At(RequestRate {
                per_second: NonZeroU32::new(50).unwrap(),
                burst: NonZeroU32::new(100).unwrap(),
            }))
        );
        assert_eq!(
            model.realm_requests_per_address,
            Some(Limit::At(RequestRate {
                per_second: NonZeroU32::new(5).unwrap(),
                burst: NonZeroU32::new(10).unwrap(),
            }))
        );
        assert_eq!(model.admin_requests, Some(Limit::Unlimited));
        assert_eq!(
            (model.realms, model.clients, model.users),
            (Some(Limit::At(3)), None, Some(Limit::Unlimited))
        );
        assert_eq!(LimitsRepresentation::from(&model), limits);
        assert!(
            serde_json::from_value::<LimitsRepresentation>(
                serde_json::json!({"realmRequests": {"perSecond": 0, "burst": 1}})
            )
            .is_err(),
            "a rate of zero"
        );
    }
}
