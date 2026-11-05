use std::num::NonZeroU32;

use kc_model::{Limit, RequestRate, TenantLimits};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// What a tenant may use where it differs from the server's defaults. Operators set it; every
/// instance applies a change with the tenant's next request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct LimitsRepresentation {
    /// Requests to its realms (protocol endpoints, logins, the account API) on each instance;
    /// unset: the server's default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realm_requests: Option<RateLimitRepresentation>,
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
}

/// How many may be held at most, or `"unlimited"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum QuotaRepresentation {
    AtMost(u64),
    Unlimited(Unlimited),
}

impl From<Limit<u64>> for QuotaRepresentation {
    fn from(limit: Limit<u64>) -> Self {
        match limit {
            Limit::At(most) => Self::AtMost(most),
            Limit::Unlimited => Self::Unlimited(Unlimited::Unlimited),
        }
    }
}

impl From<QuotaRepresentation> for Limit<u64> {
    fn from(quota: QuotaRepresentation) -> Self {
        match quota {
            QuotaRepresentation::AtMost(most) => Self::At(most),
            QuotaRepresentation::Unlimited(Unlimited::Unlimited) => Self::Unlimited,
        }
    }
}

/// A rate of requests with a burst on top, or `"unlimited"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum RateLimitRepresentation {
    Rate(RequestRateRepresentation),
    Unlimited(Unlimited),
}

/// Up to `burst` requests at once, refilled at `perSecond`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestRateRepresentation {
    pub per_second: NonZeroU32,
    pub burst: NonZeroU32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Unlimited {
    Unlimited,
}

impl From<Limit<RequestRate>> for RateLimitRepresentation {
    fn from(limit: Limit<RequestRate>) -> Self {
        match limit {
            Limit::At(rate) => Self::Rate(RequestRateRepresentation {
                per_second: rate.per_second,
                burst: rate.burst,
            }),
            Limit::Unlimited => Self::Unlimited(Unlimited::Unlimited),
        }
    }
}

impl From<RateLimitRepresentation> for Limit<RequestRate> {
    fn from(limit: RateLimitRepresentation) -> Self {
        match limit {
            RateLimitRepresentation::Rate(rate) => Self::At(RequestRate {
                per_second: rate.per_second,
                burst: rate.burst,
            }),
            RateLimitRepresentation::Unlimited(Unlimited::Unlimited) => Self::Unlimited,
        }
    }
}

impl From<&TenantLimits> for LimitsRepresentation {
    fn from(limits: &TenantLimits) -> Self {
        Self {
            realm_requests: limits.realm_requests.map(Into::into),
            admin_requests: limits.admin_requests.map(Into::into),
            realms: limits.realms.map(Into::into),
            clients: limits.clients.map(Into::into),
            users: limits.users.map(Into::into),
            extensions: limits.extensions.map(Into::into),
            extension_module_bytes: limits.extension_module_bytes.map(Into::into),
        }
    }
}

impl From<LimitsRepresentation> for TenantLimits {
    fn from(limits: LimitsRepresentation) -> Self {
        Self {
            realm_requests: limits.realm_requests.map(Into::into),
            admin_requests: limits.admin_requests.map(Into::into),
            realms: limits.realms.map(Into::into),
            clients: limits.clients.map(Into::into),
            users: limits.users.map(Into::into),
            extensions: limits.extensions.map(Into::into),
            extension_module_bytes: limits.extension_module_bytes.map(Into::into),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_are_written_in_camel_case_or_as_unlimited() {
        let limits: LimitsRepresentation = serde_json::from_value(serde_json::json!({
            "realmRequests": {"perSecond": 50, "burst": 100},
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
