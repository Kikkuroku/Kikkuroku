use kc_admin_api::representation::settings::{
    ClientSessionLimitsRepresentation, OfflineSessionLimitsRepresentation,
    SessionLimitsRepresentation, SessionSettingsRepresentation,
};
use serde::Deserialize;

use super::positive;
use crate::vocabulary::realm_setting::session;

/// Keycloak's session timeouts in seconds. Zero or less is Keycloak's default for the realm's
/// sessions, and no limit of their own for client sessions.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct KcSessions {
    sso_session_idle_timeout: Option<i64>,
    sso_session_max_lifespan: Option<i64>,
    remember_me: Option<bool>,
    sso_session_idle_timeout_remember_me: Option<i64>,
    sso_session_max_lifespan_remember_me: Option<i64>,
    offline_session_idle_timeout: Option<i64>,
    offline_session_max_lifespan_enabled: Option<bool>,
    offline_session_max_lifespan: Option<i64>,
    client_session_idle_timeout: Option<i64>,
    client_session_max_lifespan: Option<i64>,
    client_offline_session_idle_timeout: Option<i64>,
    client_offline_session_max_lifespan: Option<i64>,
}

impl KcSessions {
    /// The native group, if the export sets any of it. Remember-me sessions last at least as
    /// long as the others, as in Keycloak.
    pub(crate) fn group(&self) -> Option<SessionSettingsRepresentation> {
        (*self != Self::default()).then(|| {
            let sso = SessionLimitsRepresentation {
                idle_seconds: positive(self.sso_session_idle_timeout)
                    .unwrap_or(session::DEFAULT_IDLE),
                max_lifespan_seconds: positive(self.sso_session_max_lifespan)
                    .unwrap_or(session::DEFAULT_MAX_LIFESPAN),
            };
            let remember_me =
                (self.remember_me == Some(true)).then(|| SessionLimitsRepresentation {
                    idle_seconds: positive(self.sso_session_idle_timeout_remember_me)
                        .map_or(sso.idle_seconds, |idle| idle.max(sso.idle_seconds)),
                    max_lifespan_seconds: positive(self.sso_session_max_lifespan_remember_me)
                        .map_or(sso.max_lifespan_seconds, |max| {
                            max.max(sso.max_lifespan_seconds)
                        }),
                });
            let offline = OfflineSessionLimitsRepresentation {
                idle_seconds: positive(self.offline_session_idle_timeout)
                    .unwrap_or(session::DEFAULT_OFFLINE_IDLE),
                max_lifespan_seconds: (self.offline_session_max_lifespan_enabled == Some(true))
                    .then(|| {
                        positive(self.offline_session_max_lifespan)
                            .unwrap_or(session::DEFAULT_OFFLINE_MAX_LIFESPAN)
                    }),
            };
            SessionSettingsRepresentation {
                sso,
                remember_me,
                offline,
                client: ClientSessionLimitsRepresentation {
                    idle_seconds: positive(self.client_session_idle_timeout),
                    max_lifespan_seconds: positive(self.client_session_max_lifespan),
                },
                client_offline: ClientSessionLimitsRepresentation {
                    idle_seconds: positive(self.client_offline_session_idle_timeout),
                    max_lifespan_seconds: positive(self.client_offline_session_max_lifespan),
                },
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn group(export: serde_json::Value) -> Option<SessionSettingsRepresentation> {
        serde_json::from_value::<KcSessions>(export)
            .unwrap()
            .group()
    }

    #[test]
    fn timeouts_carry_over() {
        let read = group(json!({
            "ssoSessionIdleTimeout": 900, "ssoSessionMaxLifespan": 7200,
            "offlineSessionIdleTimeout": 86400, "offlineSessionMaxLifespanEnabled": true,
            "offlineSessionMaxLifespan": 604_800,
            "clientSessionIdleTimeout": 600, "clientSessionMaxLifespan": 0,
            "clientOfflineSessionIdleTimeout": 0, "clientOfflineSessionMaxLifespan": 3600,
        }))
        .unwrap();
        assert_eq!(
            (read.sso.idle_seconds, read.sso.max_lifespan_seconds),
            (900, 7200)
        );
        assert_eq!(read.remember_me, None);
        assert_eq!(
            (read.offline.idle_seconds, read.offline.max_lifespan_seconds),
            (86_400, Some(604_800))
        );
        assert_eq!(
            (read.client.idle_seconds, read.client.max_lifespan_seconds),
            (Some(600), None)
        );
        assert_eq!(read.client_offline.max_lifespan_seconds, Some(3600));
    }

    #[test]
    fn zero_is_keycloak_s_default() {
        let read = group(json!({
            "ssoSessionIdleTimeout": 0, "ssoSessionMaxLifespan": -1,
            "offlineSessionIdleTimeout": 0, "offlineSessionMaxLifespanEnabled": true,
            "offlineSessionMaxLifespan": 0,
        }))
        .unwrap();
        assert_eq!(
            (read.sso.idle_seconds, read.sso.max_lifespan_seconds),
            (1800, 36_000)
        );
        assert_eq!(
            (read.offline.idle_seconds, read.offline.max_lifespan_seconds),
            (2_592_000, Some(5_184_000))
        );
        let unlimited = group(json!({"offlineSessionMaxLifespan": 600})).unwrap();
        assert_eq!(unlimited.offline.max_lifespan_seconds, None);
    }

    #[test]
    fn remember_me_lasts_at_least_as_long_as_other_sessions() {
        let read = group(json!({
            "rememberMe": true, "ssoSessionIdleTimeout": 1800, "ssoSessionMaxLifespan": 36000,
            "ssoSessionIdleTimeoutRememberMe": 600, "ssoSessionMaxLifespanRememberMe": 604_800,
        }))
        .unwrap();
        let remembered = read.remember_me.unwrap();
        assert_eq!(
            (remembered.idle_seconds, remembered.max_lifespan_seconds),
            (1800, 604_800)
        );
        let off = group(json!({"rememberMe": false, "ssoSessionIdleTimeoutRememberMe": 600}));
        assert_eq!(off.unwrap().remember_me, None);
    }

    #[test]
    fn exports_without_timeouts_keep_the_realm_s() {
        assert_eq!(group(json!({})), None);
    }
}
