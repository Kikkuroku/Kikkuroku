use std::collections::BTreeMap;

use kc_admin_api::representation::settings::{
    CibaPolicyRepresentation, DeviceGrantPolicyRepresentation, OAuthPoliciesRepresentation,
    ParPolicyRepresentation,
};
use kc_model::realm::CibaDeliveryMode;
use serde::Deserialize;

use super::{Unsettled, attribute, non_negative, positive};
use crate::vocabulary::realm_setting::oauth;

/// Keycloak's device grant lifespans; CIBA and pushed authorization requests are realm
/// attributes. Seconds throughout.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct KcOAuth {
    oauth2_device_code_lifespan: Option<i64>,
    oauth2_device_polling_interval: Option<i64>,
}

impl KcOAuth {
    /// The native group, if the export sets any of it; zero lifespans are the defaults.
    pub(crate) fn group(
        &self,
        attributes: &BTreeMap<String, String>,
    ) -> Result<Option<OAuthPoliciesRepresentation>, Unsettled> {
        let expires_in = attribute(attributes, oauth::CIBA_EXPIRES_IN)?;
        let interval = attribute(attributes, oauth::CIBA_INTERVAL)?;
        let request_uri_lifespan = attribute(attributes, oauth::PAR_REQUEST_URI_LIFESPAN)?;
        let mode = attributes.get(oauth::CIBA_DELIVERY_MODE);
        let set = [expires_in, interval, request_uri_lifespan]
            .iter()
            .any(Option::is_some);
        if *self == Self::default() && !set && mode.is_none() {
            return Ok(None);
        }
        let defaults = OAuthPoliciesRepresentation::default();
        Ok(Some(OAuthPoliciesRepresentation {
            ciba: CibaPolicyRepresentation {
                delivery_mode: mode
                    .map_or(Ok(defaults.ciba.delivery_mode), |mode| delivery_mode(mode))?,
                expires_in_seconds: positive(expires_in)
                    .unwrap_or(defaults.ciba.expires_in_seconds),
                interval_seconds: non_negative(interval).unwrap_or(defaults.ciba.interval_seconds),
            },
            par: ParPolicyRepresentation {
                request_uri_lifespan_seconds: positive(request_uri_lifespan)
                    .unwrap_or(defaults.par.request_uri_lifespan_seconds),
            },
            device: DeviceGrantPolicyRepresentation {
                code_lifespan_seconds: positive(self.oauth2_device_code_lifespan)
                    .unwrap_or(defaults.device.code_lifespan_seconds),
                polling_interval_seconds: positive(self.oauth2_device_polling_interval)
                    .unwrap_or(defaults.device.polling_interval_seconds),
            },
        }))
    }
}

fn delivery_mode(mode: &str) -> Result<CibaDeliveryMode, Unsettled> {
    match mode {
        oauth::POLL => Ok(CibaDeliveryMode::Poll),
        oauth::PING => Ok(CibaDeliveryMode::Ping),
        other => Err(Unsettled::Invalid {
            setting: oauth::CIBA_DELIVERY_MODE,
            value: other.to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn group(
        export: Value,
        attributes: &[(&str, &str)],
    ) -> Result<Option<OAuthPoliciesRepresentation>, Unsettled> {
        let attributes = attributes
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        serde_json::from_value::<KcOAuth>(export)
            .unwrap()
            .group(&attributes)
    }

    #[test]
    fn lifespans_carry_over() {
        let read = group(
            json!({"oauth2DeviceCodeLifespan": 900, "oauth2DevicePollingInterval": 10}),
            &[
                (oauth::CIBA_DELIVERY_MODE, "ping"),
                (oauth::CIBA_EXPIRES_IN, "300"),
                (oauth::CIBA_INTERVAL, "0"),
                (oauth::PAR_REQUEST_URI_LIFESPAN, "90"),
            ],
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            read,
            OAuthPoliciesRepresentation {
                ciba: CibaPolicyRepresentation {
                    delivery_mode: CibaDeliveryMode::Ping,
                    expires_in_seconds: 300,
                    interval_seconds: 0,
                },
                par: ParPolicyRepresentation {
                    request_uri_lifespan_seconds: 90
                },
                device: DeviceGrantPolicyRepresentation {
                    code_lifespan_seconds: 900,
                    polling_interval_seconds: 10
                },
            }
        );
    }

    #[test]
    fn zero_lifespans_are_the_defaults_and_unknown_modes_refused() {
        let read = group(json!({"oauth2DeviceCodeLifespan": 0}), &[]);
        assert_eq!(read, Ok(Some(OAuthPoliciesRepresentation::default())));
        assert_eq!(group(json!({}), &[]), Ok(None));
        assert!(group(json!({}), &[(oauth::CIBA_DELIVERY_MODE, "push")]).is_err());
    }
}
