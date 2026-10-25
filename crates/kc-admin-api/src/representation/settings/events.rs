use std::collections::BTreeSet;

use kc_model::realm::{AdminEventStorage, EventSettings, LoginEventStorage};
use kc_model::validation::{Validated, validated};
use kc_model::{ProviderId, Realm};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::representation::{from_seconds, positive, seconds};
use crate::vocabulary::{field, settings};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct EventSettingsRepresentation {
    /// Listeners receive every event, stored or not.
    pub listeners: BTreeSet<ProviderId>,
    /// `None`: login events are not stored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_events: Option<LoginEventStorageRepresentation>,
    /// `None`: admin events are not stored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_events: Option<AdminEventStorageRepresentation>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct LoginEventStorageRepresentation {
    /// `None`: kept forever.
    pub expiration_seconds: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct AdminEventStorageRepresentation {
    pub include_representation: bool,
    /// `None`: kept forever.
    pub expiration_seconds: Option<u64>,
}

impl SettingsGroup for EventSettingsRepresentation {
    const SEGMENT: &'static str = settings::EVENTS;

    fn read(realm: &Realm) -> Self {
        let events = &realm.events;
        Self {
            listeners: events.listeners.clone(),
            login_events: events.login_events.as_ref().map(|storage| {
                LoginEventStorageRepresentation {
                    expiration_seconds: storage.expiration.map(seconds),
                }
            }),
            admin_events: events.admin_events.as_ref().map(|storage| {
                AdminEventStorageRepresentation {
                    include_representation: storage.include_representation,
                    expiration_seconds: storage.expiration.map(seconds),
                }
            }),
        }
    }

    fn apply(self, realm: Realm) -> Validated<Realm> {
        let expiration = |parent: &'static str, expiration: Option<u64>| {
            expiration
                .and_then(|seconds| positive(field::EXPIRATION, seconds))
                .map(|error| error.within(parent))
        };
        let errors = [
            self.login_events
                .as_ref()
                .and_then(|storage| expiration(field::LOGIN_EVENTS, storage.expiration_seconds)),
            self.admin_events
                .as_ref()
                .and_then(|storage| expiration(field::ADMIN_EVENTS, storage.expiration_seconds)),
        ];
        let events = EventSettings {
            listeners: self.listeners,
            login_events: self.login_events.map(|storage| LoginEventStorage {
                expiration: storage.expiration_seconds.map(from_seconds),
            }),
            admin_events: self.admin_events.map(|storage| AdminEventStorage {
                include_representation: storage.include_representation,
                expiration: storage.expiration_seconds.map(from_seconds),
            }),
        };
        validated(Realm { events, ..realm }, errors.into_iter().flatten())
    }
}
