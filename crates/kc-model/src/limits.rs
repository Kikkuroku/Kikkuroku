//! What a tenant may use: how many requests each instance serves it.

use std::num::NonZeroU32;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A sustained rate of requests with a burst on top: up to `burst` at once, refilled at
/// `per_second`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestRate {
    pub per_second: NonZeroU32,
    pub burst: NonZeroU32,
}

/// A limit, or none: written as the limit itself or as `"unlimited"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Limit<T> {
    At(T),
    Unlimited,
}

/// [`Limit`] as it is written.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Written<T> {
    At(T),
    Word(Word),
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Word {
    Unlimited,
}

impl<T: Serialize> Serialize for Limit<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::At(limit) => limit.serialize(serializer),
            Self::Unlimited => Word::Unlimited.serialize(serializer),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Limit<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Written::deserialize(deserializer).map(|written| match written {
            Written::At(limit) => Self::At(limit),
            Written::Word(Word::Unlimited) => Self::Unlimited,
        })
    }
}

/// What a tenant may use, where it differs from the server's defaults (`None`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TenantLimits {
    /// Requests to its realms (protocol endpoints, logins, the account API) on each instance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realm_requests: Option<Limit<RequestRate>>,
    /// Requests to its admin API on each instance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_requests: Option<Limit<RequestRate>>,
}

impl TenantLimits {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_are_written_as_themselves_or_unlimited() {
        let limits = TenantLimits {
            realm_requests: Some(Limit::At(RequestRate {
                per_second: NonZeroU32::new(50).unwrap(),
                burst: NonZeroU32::new(100).unwrap(),
            })),
            admin_requests: Some(Limit::Unlimited),
        };
        let written = serde_json::to_value(limits).unwrap();
        assert_eq!(
            written,
            serde_json::json!({
                "realm_requests": {"per_second": 50, "burst": 100},
                "admin_requests": "unlimited",
            })
        );
        assert_eq!(
            serde_json::from_value::<TenantLimits>(written).unwrap(),
            limits
        );
        assert_eq!(
            serde_json::from_value::<TenantLimits>(serde_json::json!({})).unwrap(),
            TenantLimits::default()
        );
        assert!(
            serde_json::from_value::<TenantLimits>(serde_json::json!({"realm_requests": "none"}))
                .is_err()
        );
    }
}
