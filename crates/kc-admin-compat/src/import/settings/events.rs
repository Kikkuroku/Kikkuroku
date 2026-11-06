use std::collections::{BTreeMap, BTreeSet};

use kc_admin_api::representation::settings::{
    AdminEventStorageRepresentation, EventSettingsRepresentation, LoginEventStorageRepresentation,
};
use kc_model::ProviderId;
use serde::Deserialize;

use super::{Unsettled, attribute, positive};
use crate::vocabulary::realm_setting::{self as setting, event};

/// Keycloak's event settings; expirations in seconds.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct KcEvents {
    events_enabled: Option<bool>,
    events_expiration: Option<i64>,
    events_listeners: Option<Vec<String>>,
    admin_events_enabled: Option<bool>,
    admin_events_details_enabled: Option<bool>,
}

impl KcEvents {
    /// The native group, if the export sets any of it. Keycloak's default logging listener is
    /// left out; other listeners keep their names.
    pub(crate) fn group(
        &self,
        attributes: &BTreeMap<String, String>,
    ) -> Result<Option<EventSettingsRepresentation>, Unsettled> {
        let admin_expiration = attribute(attributes, event::ADMIN_EVENTS_EXPIRATION)?;
        if *self == Self::default() && admin_expiration.is_none() {
            return Ok(None);
        }
        let listeners = self
            .events_listeners
            .iter()
            .flatten()
            .filter(|name| name.as_str() != event::JBOSS_LOGGING)
            .map(|name| {
                name.parse::<ProviderId>().map_err(|_| Unsettled::Invalid {
                    setting: setting::EVENTS_LISTENERS,
                    value: name.clone(),
                })
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        Ok(Some(EventSettingsRepresentation {
            listeners,
            login_events: (self.events_enabled == Some(true)).then(|| {
                LoginEventStorageRepresentation {
                    expiration_seconds: positive(self.events_expiration),
                }
            }),
            admin_events: (self.admin_events_enabled == Some(true)).then(|| {
                AdminEventStorageRepresentation {
                    include_representation: self.admin_events_details_enabled == Some(true),
                    expiration_seconds: positive(admin_expiration),
                }
            }),
        }))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn group(
        export: Value,
        admin_expiration: Option<&str>,
    ) -> Result<Option<EventSettingsRepresentation>, Unsettled> {
        let attributes = admin_expiration
            .map(|seconds| {
                (
                    event::ADMIN_EVENTS_EXPIRATION.to_owned(),
                    seconds.to_owned(),
                )
            })
            .into_iter()
            .collect();
        serde_json::from_value::<KcEvents>(export)
            .unwrap()
            .group(&attributes)
    }

    #[test]
    fn stored_events_and_listeners_carry_over() {
        let read = group(
            json!({"eventsEnabled": true, "eventsExpiration": 86400,
                   "eventsListeners": ["jboss-logging", "email", "metrics"],
                   "adminEventsEnabled": true, "adminEventsDetailsEnabled": true}),
            Some("604800"),
        )
        .unwrap()
        .unwrap();
        let names: Vec<&str> = read.listeners.iter().map(ProviderId::as_str).collect();
        assert_eq!(names, ["email", "metrics"]);
        assert_eq!(read.login_events.unwrap().expiration_seconds, Some(86_400));
        let admin = read.admin_events.unwrap();
        assert!(admin.include_representation);
        assert_eq!(admin.expiration_seconds, Some(604_800));
    }

    #[test]
    fn events_off_are_not_stored() {
        let read = group(
            json!({"eventsEnabled": false, "eventsListeners": ["jboss-logging"]}),
            None,
        );
        assert_eq!(read, Ok(Some(EventSettingsRepresentation::default())));
        let forever = group(json!({"eventsEnabled": true, "eventsExpiration": 0}), None);
        assert_eq!(
            forever
                .unwrap()
                .unwrap()
                .login_events
                .unwrap()
                .expiration_seconds,
            None
        );
        assert_eq!(group(json!({}), None), Ok(None));
    }

    #[test]
    fn unreadable_listeners_and_expirations_are_refused() {
        assert!(group(json!({"eventsListeners": ["not a name"]}), None).is_err());
        assert!(group(json!({}), Some("soon")).is_err());
    }
}
