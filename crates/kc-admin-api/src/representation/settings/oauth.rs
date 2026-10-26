use kc_model::Realm;
use kc_model::realm::{CibaDeliveryMode, CibaPolicy, DeviceGrantPolicy, OAuthPolicies, ParPolicy};
use kc_model::validation::{Validated, validated};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::representation::{from_seconds, positive, seconds};
use crate::vocabulary::{field, settings};

/// Policies of the grants and requests beyond the authorization code flow.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct OAuthPoliciesRepresentation {
    /// Client-initiated backchannel authentication.
    pub ciba: CibaPolicyRepresentation,
    /// Pushed authorization requests.
    pub par: ParPolicyRepresentation,
    /// The device authorization grant.
    pub device: DeviceGrantPolicyRepresentation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct CibaPolicyRepresentation {
    pub delivery_mode: CibaDeliveryMode,
    pub expires_in_seconds: u64,
    /// The least time between two polls.
    pub interval_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ParPolicyRepresentation {
    pub request_uri_lifespan_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct DeviceGrantPolicyRepresentation {
    pub code_lifespan_seconds: u64,
    /// The least time between two polls.
    pub polling_interval_seconds: u64,
}

impl Default for CibaPolicyRepresentation {
    fn default() -> Self {
        Self::from(&CibaPolicy::default())
    }
}

impl Default for ParPolicyRepresentation {
    fn default() -> Self {
        Self::from(&ParPolicy::default())
    }
}

impl Default for DeviceGrantPolicyRepresentation {
    fn default() -> Self {
        Self::from(&DeviceGrantPolicy::default())
    }
}

impl From<&CibaPolicy> for CibaPolicyRepresentation {
    fn from(policy: &CibaPolicy) -> Self {
        Self {
            delivery_mode: policy.delivery_mode,
            expires_in_seconds: seconds(policy.expires_in),
            interval_seconds: seconds(policy.interval),
        }
    }
}

impl From<&ParPolicy> for ParPolicyRepresentation {
    fn from(policy: &ParPolicy) -> Self {
        Self {
            request_uri_lifespan_seconds: seconds(policy.request_uri_lifespan),
        }
    }
}

impl From<&DeviceGrantPolicy> for DeviceGrantPolicyRepresentation {
    fn from(policy: &DeviceGrantPolicy) -> Self {
        Self {
            code_lifespan_seconds: seconds(policy.code_lifespan),
            polling_interval_seconds: seconds(policy.polling_interval),
        }
    }
}

impl SettingsGroup for OAuthPoliciesRepresentation {
    const SEGMENT: &'static str = settings::OAUTH;

    fn read(realm: &Realm) -> Self {
        Self {
            ciba: (&realm.oauth.ciba).into(),
            par: (&realm.oauth.par).into(),
            device: (&realm.oauth.device).into(),
        }
    }

    /// Lifespans must be positive.
    fn apply(self, realm: Realm) -> Validated<Realm> {
        let errors = [
            positive(field::EXPIRES_IN_SECONDS, self.ciba.expires_in_seconds)
                .map(|error| error.within(field::CIBA)),
            positive(
                field::REQUEST_URI_LIFESPAN,
                self.par.request_uri_lifespan_seconds,
            )
            .map(|error| error.within(field::PAR)),
            positive(field::CODE_LIFESPAN, self.device.code_lifespan_seconds)
                .map(|error| error.within(field::DEVICE)),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
        let oauth = OAuthPolicies {
            ciba: CibaPolicy {
                delivery_mode: self.ciba.delivery_mode,
                expires_in: from_seconds(self.ciba.expires_in_seconds),
                interval: from_seconds(self.ciba.interval_seconds),
            },
            par: ParPolicy {
                request_uri_lifespan: from_seconds(self.par.request_uri_lifespan_seconds),
            },
            device: DeviceGrantPolicy {
                code_lifespan: from_seconds(self.device.code_lifespan_seconds),
                polling_interval: from_seconds(self.device.polling_interval_seconds),
            },
        };
        validated(Realm { oauth, ..realm }, errors)
    }
}
