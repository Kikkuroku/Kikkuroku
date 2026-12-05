//! What a tenant may use: how many requests each instance serves it, how many realms, clients,
//! users and components it may hold, and how much of the components' runtime they may take.

mod quotas;
mod share;

use std::num::{NonZeroU32, NonZeroU64};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub use self::quotas::{Quota, Quotas};
pub use self::share::ComponentShare;

/// A sustained rate of requests with a burst on top: up to `burst` at once, refilled at
/// `per_second`.
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestRate {
    /// Requests per second, sustained.
    pub per_second: NonZeroU32,
    /// Requests at once on top.
    pub burst: NonZeroU32,
}

/// The part of a tenant's realm rate one client address gets unless a limit says otherwise.
const ADDRESS_SHARE_DIVISOR: NonZeroU32 = match NonZeroU32::new(2) {
    Some(divisor) => divisor,
    None => NonZeroU32::MIN,
};

impl RequestRate {
    /// This rate divided by `divisor`, rounded down to at least one request per second with
    /// a burst of one.
    #[must_use]
    pub fn divided_by(self, divisor: NonZeroU32) -> Self {
        let part = |whole: NonZeroU32| {
            whole
                .get()
                .checked_div(divisor.get())
                .and_then(NonZeroU32::new)
                .unwrap_or(NonZeroU32::MIN)
        };
        Self {
            per_second: part(self.per_second),
            burst: part(self.burst),
        }
    }
}

/// A limit, or none: written as the limit itself or as `"unlimited"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Limit<T> {
    At(T),
    Unlimited,
}

impl<T> Limit<T> {
    /// The bound `limit` sets; none when it is unlimited or unset.
    pub fn bound(limit: Option<Self>) -> Option<T> {
        match limit {
            Some(Self::At(bound)) => Some(bound),
            Some(Self::Unlimited) | None => None,
        }
    }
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

/// [`Word::Unlimited`] as it is written.
#[cfg(feature = "openapi")]
const UNLIMITED: &str = "unlimited";

#[cfg(feature = "openapi")]
impl<T: schemars::JsonSchema> schemars::JsonSchema for Limit<T> {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        format!("Limit_{}", T::schema_name()).into()
    }

    fn inline_schema() -> bool {
        true
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "anyOf": [
                generator.subschema_for::<T>(),
                { "const": UNLIMITED, "description": "No limit." },
            ],
        })
    }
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
#[cfg_attr(feature = "openapi", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TenantLimits {
    /// Requests to its realms (protocol endpoints, logins, the account API) on each instance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realm_requests: Option<Limit<RequestRate>>,
    /// Requests to its realms from one client address (the /64 network of an IPv6 address) on
    /// each instance; unset, half of `realm_requests`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realm_requests_per_address: Option<Limit<RequestRate>>,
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
    /// Calls of its components running at once on each instance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_concurrency: Option<Limit<NonZeroU64>>,
    /// CPU time of each call of its components, in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_cpu_millis: Option<Limit<NonZeroU64>>,
    /// Memory of each instance of its components, in MiB.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extension_memory_mib: Option<Limit<NonZeroU64>>,
}

impl TenantLimits {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The rate of requests to its realms one client address gets: the limit set for it, else
    /// half of `realm_requests`; none is unlimited.
    #[must_use]
    pub fn realm_rate_per_address(&self) -> Option<RequestRate> {
        match self.realm_requests_per_address {
            Some(Limit::At(rate)) => Some(rate),
            Some(Limit::Unlimited) => None,
            None => {
                Limit::bound(self.realm_requests).map(|rate| rate.divided_by(ADDRESS_SHARE_DIVISOR))
            }
        }
    }

    /// These limits where they are set, else `defaults`'.
    #[must_use]
    pub fn over(self, defaults: Self) -> Self {
        Self {
            realm_requests: self.realm_requests.or(defaults.realm_requests),
            realm_requests_per_address: self
                .realm_requests_per_address
                .or(defaults.realm_requests_per_address),
            admin_requests: self.admin_requests.or(defaults.admin_requests),
            realms: self.realms.or(defaults.realms),
            clients: self.clients.or(defaults.clients),
            users: self.users.or(defaults.users),
            extensions: self.extensions.or(defaults.extensions),
            extension_module_bytes: self
                .extension_module_bytes
                .or(defaults.extension_module_bytes),
            extension_concurrency: self
                .extension_concurrency
                .or(defaults.extension_concurrency),
            extension_cpu_millis: self.extension_cpu_millis.or(defaults.extension_cpu_millis),
            extension_memory_mib: self.extension_memory_mib.or(defaults.extension_memory_mib),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rate(per_second: u32, burst: u32) -> RequestRate {
        RequestRate {
            per_second: NonZeroU32::new(per_second).unwrap(),
            burst: NonZeroU32::new(burst).unwrap(),
        }
    }

    #[test]
    fn an_address_gets_half_of_the_realm_rate_unless_a_limit_says_otherwise() {
        let limited = |realm, per_address| TenantLimits {
            realm_requests: realm,
            realm_requests_per_address: per_address,
            ..TenantLimits::default()
        };
        let realm = Some(Limit::At(rate(50, 101)));
        assert_eq!(
            limited(realm, None).realm_rate_per_address(),
            Some(rate(25, 50))
        );
        assert_eq!(
            limited(Some(Limit::At(rate(1, 1))), None).realm_rate_per_address(),
            Some(rate(1, 1)),
            "never less than one request"
        );
        assert_eq!(
            limited(realm, Some(Limit::At(rate(5, 5)))).realm_rate_per_address(),
            Some(rate(5, 5))
        );
        assert_eq!(
            limited(realm, Some(Limit::Unlimited)).realm_rate_per_address(),
            None
        );
        assert_eq!(limited(None, None).realm_rate_per_address(), None);
        assert_eq!(
            limited(Some(Limit::Unlimited), None).realm_rate_per_address(),
            None
        );
        let own = limited(None, Some(Limit::Unlimited)).over(limited(realm, None));
        assert_eq!(
            own.realm_rate_per_address(),
            None,
            "the tenant's own limit wins"
        );
    }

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

    #[cfg(feature = "openapi")]
    #[test]
    fn the_schema_of_a_limit_takes_the_limit_or_the_word_written() {
        assert_eq!(
            serde_json::to_value(Word::Unlimited).unwrap(),
            serde_json::json!(UNLIMITED)
        );
        let schema = schemars::schema_for!(Limit<u64>).to_value();
        assert_eq!(schema["anyOf"][1]["const"], serde_json::json!(UNLIMITED));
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
