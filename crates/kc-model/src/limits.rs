//! What a tenant may use: how many requests each instance serves it, and how many realms,
//! clients, users and components it may hold.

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
    /// Realms it may hold.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realms: Option<Limit<u64>>,
    /// Clients it may hold across its realms, the realms' built-in clients included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clients: Option<Limit<u64>>,
    /// Users it may hold across its realms, service accounts not counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub users: Option<Limit<u64>>,
    /// Components installed across its realms.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Limit<u64>>,
    /// Bytes of the component modules stored across its realms.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_module_bytes: Option<Limit<u64>>,
}

impl TenantLimits {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// These limits where they are set, else `defaults`'.
    #[must_use]
    pub fn over(self, defaults: Self) -> Self {
        Self {
            realm_requests: self.realm_requests.or(defaults.realm_requests),
            admin_requests: self.admin_requests.or(defaults.admin_requests),
            realms: self.realms.or(defaults.realms),
            clients: self.clients.or(defaults.clients),
            users: self.users.or(defaults.users),
            extensions: self.extensions.or(defaults.extensions),
            extension_module_bytes: self
                .extension_module_bytes
                .or(defaults.extension_module_bytes),
        }
    }

    /// The quotas among these limits; unset ones are unlimited.
    #[must_use]
    pub fn quotas(&self) -> Quotas {
        let at_most = |limit: Option<Limit<u64>>| match limit {
            Some(Limit::At(most)) => Some(most),
            Some(Limit::Unlimited) | None => None,
        };
        Quotas {
            realms: at_most(self.realms),
            clients: at_most(self.clients),
            users: at_most(self.users),
            extensions: at_most(self.extensions),
            extension_module_bytes: at_most(self.extension_module_bytes),
        }
    }
}

/// How many realms, clients, users and components a tenant may hold at most; `None` is
/// unlimited.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Quotas {
    pub realms: Option<u64>,
    pub clients: Option<u64>,
    pub users: Option<u64>,
    pub extensions: Option<u64>,
    pub extension_module_bytes: Option<u64>,
}

/// What a quota counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Quota {
    Realms,
    Clients,
    /// Users, service accounts not counted.
    Users,
    /// Installed components.
    Extensions,
    /// Bytes of the stored component modules.
    ExtensionModuleBytes,
}

impl Quotas {
    /// The most of `quota` a tenant may hold; `None` is unlimited.
    #[must_use]
    pub const fn of(self, quota: Quota) -> Option<u64> {
        match quota {
            Quota::Realms => self.realms,
            Quota::Clients => self.clients,
            Quota::Users => self.users,
            Quota::Extensions => self.extensions,
            Quota::ExtensionModuleBytes => self.extension_module_bytes,
        }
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
            users: Some(Limit::At(1_000)),
            ..TenantLimits::default()
        };
        let written = serde_json::to_value(limits).unwrap();
        assert_eq!(
            written,
            serde_json::json!({
                "realm_requests": {"per_second": 50, "burst": 100},
                "admin_requests": "unlimited",
                "users": 1000,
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

    #[test]
    fn a_tenant_s_own_limits_go_over_the_defaults() {
        let defaults = TenantLimits {
            realms: Some(Limit::At(3)),
            clients: Some(Limit::At(10)),
            ..TenantLimits::default()
        };
        let own = TenantLimits {
            clients: Some(Limit::Unlimited),
            users: Some(Limit::At(5)),
            ..TenantLimits::default()
        };
        assert_eq!(
            own.over(defaults).quotas(),
            Quotas {
                realms: Some(3),
                users: Some(5),
                ..Quotas::default()
            }
        );
    }
}
