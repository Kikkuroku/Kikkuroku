use std::num::{NonZeroU32, NonZeroU64};

use kc_model::{Limit, RequestRate};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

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

/// A positive bound, or `"unlimited"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum ShareRepresentation {
    AtMost(NonZeroU64),
    Unlimited(Unlimited),
}

impl From<Limit<NonZeroU64>> for ShareRepresentation {
    fn from(limit: Limit<NonZeroU64>) -> Self {
        match limit {
            Limit::At(most) => Self::AtMost(most),
            Limit::Unlimited => Self::Unlimited(Unlimited::Unlimited),
        }
    }
}

impl From<ShareRepresentation> for Limit<NonZeroU64> {
    fn from(share: ShareRepresentation) -> Self {
        match share {
            ShareRepresentation::AtMost(most) => Self::At(most),
            ShareRepresentation::Unlimited(Unlimited::Unlimited) => Self::Unlimited,
        }
    }
}
