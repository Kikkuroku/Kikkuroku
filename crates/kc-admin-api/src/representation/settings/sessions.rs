use kc_model::Realm;
use kc_model::realm::{
    ClientSessionLimits, OfflineSessionLimits, RememberMe, SessionLimits, SessionSettings,
};
use kc_model::validation::{Refusals, Refused, Validated, validated};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SettingsGroup;
use crate::representation::{from_seconds, positive, seconds};
use crate::vocabulary::{field, settings};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct SessionSettingsRepresentation {
    pub sso: SessionLimitsRepresentation,
    /// `None`: remember-me is disabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remember_me: Option<SessionLimitsRepresentation>,
    pub offline: OfflineSessionLimitsRepresentation,
    /// Unset limits fall back to `sso`.
    pub client: ClientSessionLimitsRepresentation,
    /// Unset limits fall back to `offline`.
    pub client_offline: ClientSessionLimitsRepresentation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionLimitsRepresentation {
    pub idle_seconds: u64,
    pub max_lifespan_seconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OfflineSessionLimitsRepresentation {
    pub idle_seconds: u64,
    /// `None`: offline sessions live as long as they are used.
    #[serde(default)]
    pub max_lifespan_seconds: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ClientSessionLimitsRepresentation {
    pub idle_seconds: Option<u64>,
    pub max_lifespan_seconds: Option<u64>,
}

impl Default for SessionSettingsRepresentation {
    fn default() -> Self {
        Self::from(&SessionSettings::default())
    }
}

impl From<&SessionSettings> for SessionSettingsRepresentation {
    fn from(sessions: &SessionSettings) -> Self {
        Self {
            sso: sessions.sso.into(),
            remember_me: match sessions.remember_me {
                RememberMe::Disabled => None,
                RememberMe::Enabled(limits) => Some(limits.into()),
            },
            offline: OfflineSessionLimitsRepresentation {
                idle_seconds: seconds(sessions.offline.idle),
                max_lifespan_seconds: sessions.offline.max_lifespan.map(seconds),
            },
            client: sessions.client.into(),
            client_offline: sessions.client_offline.into(),
        }
    }
}

impl From<SessionLimits> for SessionLimitsRepresentation {
    fn from(limits: SessionLimits) -> Self {
        Self {
            idle_seconds: seconds(limits.idle),
            max_lifespan_seconds: seconds(limits.max_lifespan),
        }
    }
}

impl From<ClientSessionLimits> for ClientSessionLimitsRepresentation {
    fn from(limits: ClientSessionLimits) -> Self {
        Self {
            idle_seconds: limits.idle.map(seconds),
            max_lifespan_seconds: limits.max_lifespan.map(seconds),
        }
    }
}

impl SessionLimitsRepresentation {
    fn errors(self, parent: &str) -> impl Iterator<Item = Refused> + '_ {
        [
            positive(field::IDLE, self.idle_seconds),
            positive(field::MAX_LIFESPAN, self.max_lifespan_seconds),
        ]
        .into_iter()
        .flatten()
        .map(move |error| error.within(parent))
    }

    fn model(self) -> SessionLimits {
        SessionLimits {
            idle: from_seconds(self.idle_seconds),
            max_lifespan: from_seconds(self.max_lifespan_seconds),
        }
    }
}

impl ClientSessionLimitsRepresentation {
    fn errors(self, parent: &str) -> impl Iterator<Item = Refused> + '_ {
        [
            self.idle_seconds
                .and_then(|idle| positive(field::IDLE, idle)),
            self.max_lifespan_seconds
                .and_then(|max| positive(field::MAX_LIFESPAN, max)),
        ]
        .into_iter()
        .flatten()
        .map(move |error| error.within(parent))
    }

    fn model(self) -> ClientSessionLimits {
        ClientSessionLimits {
            idle: self.idle_seconds.map(from_seconds),
            max_lifespan: self.max_lifespan_seconds.map(from_seconds),
        }
    }
}

impl SettingsGroup for SessionSettingsRepresentation {
    const SEGMENT: &'static str = settings::SESSIONS;

    fn read(realm: &Realm) -> Self {
        Self::from(&realm.sessions)
    }

    fn apply(self, realm: Realm) -> Validated<Realm> {
        let offline_errors = [
            positive(field::IDLE, self.offline.idle_seconds),
            self.offline
                .max_lifespan_seconds
                .and_then(|max| positive(field::MAX_LIFESPAN, max)),
        ]
        .into_iter()
        .flatten()
        .map(|error| error.within(field::OFFLINE));
        let errors: Refusals = self
            .sso
            .errors(field::SSO)
            .chain(
                self.remember_me
                    .iter()
                    .flat_map(|limits| limits.errors(field::REMEMBER_ME)),
            )
            .chain(offline_errors)
            .chain(self.client.errors(field::CLIENT))
            .chain(self.client_offline.errors(field::CLIENT_OFFLINE))
            .collect();
        validated(
            Realm {
                sessions: SessionSettings {
                    sso: self.sso.model(),
                    remember_me: self.remember_me.map_or(RememberMe::Disabled, |limits| {
                        RememberMe::Enabled(limits.model())
                    }),
                    offline: OfflineSessionLimits {
                        idle: from_seconds(self.offline.idle_seconds),
                        max_lifespan: self.offline.max_lifespan_seconds.map(from_seconds),
                    },
                    client: self.client.model(),
                    client_offline: self.client_offline.model(),
                },
                ..realm
            },
            errors,
        )
    }
}

#[cfg(test)]
mod tests {
    use kc_model::{RealmId, TenantContext, TenantId};

    use super::*;

    #[test]
    fn zero_limits_are_reported_with_their_path() {
        let realm = Realm::new(
            RealmId::generate(),
            TenantContext::new(TenantId::generate()),
            "main".parse().unwrap(),
        );
        let settings = SessionSettingsRepresentation {
            remember_me: Some(SessionLimitsRepresentation {
                idle_seconds: 0,
                max_lifespan_seconds: 60,
            }),
            client: ClientSessionLimitsRepresentation {
                idle_seconds: None,
                max_lifespan_seconds: Some(0),
            },
            ..SessionSettingsRepresentation::read(&realm)
        };
        let fields: Vec<String> = settings
            .apply(realm)
            .unwrap_err()
            .into_iter()
            .map(|e| e.at().to_string())
            .collect();
        assert_eq!(
            fields,
            ["rememberMe.idleSeconds", "client.maxLifespanSeconds"]
        );
    }
}
