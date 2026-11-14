use std::time::Duration;

use chrono::TimeDelta;
use kc_model::realm::{RememberMe, SessionLimits, SessionSettings};
use kc_model::{SessionKind, Timestamp, UserSession};

/// When a user session started at `started_at` and refreshed at `now` expires.
pub fn user_session_expiry(
    settings: &SessionSettings,
    kind: SessionKind,
    remember_me: bool,
    started_at: Timestamp,
    now: Timestamp,
) -> Timestamp {
    match kind {
        SessionKind::Online => expiry(online_limits(settings, remember_me), started_at, now),
        SessionKind::Offline => {
            let idle = after(now, settings.offline.idle);
            settings
                .offline
                .max_lifespan
                .map_or(idle, |max| idle.min(after(started_at, max)))
        }
    }
}

/// When a client session of `session` started at `started_at` and refreshed at `now` expires;
/// never later than the user session.
pub fn client_session_expiry(
    settings: &SessionSettings,
    session: &UserSession,
    started_at: Timestamp,
    now: Timestamp,
) -> Timestamp {
    let own = match session.kind {
        SessionKind::Online => expiry(
            settings
                .client
                .resolve(online_limits(settings, session.remember_me)),
            started_at,
            now,
        ),
        SessionKind::Offline => {
            let idle = after(
                now,
                settings
                    .client_offline
                    .idle
                    .unwrap_or(settings.offline.idle)
                    .min(settings.offline.idle),
            );
            settings
                .client_offline
                .max_lifespan
                .map_or(idle, |max| idle.min(after(started_at, max)))
        }
    };
    own.min(session.expires_at)
}

fn online_limits(settings: &SessionSettings, remember_me: bool) -> SessionLimits {
    match settings.remember_me {
        RememberMe::Enabled(limits) if remember_me => limits,
        _ => settings.sso,
    }
}

fn expiry(limits: SessionLimits, started_at: Timestamp, now: Timestamp) -> Timestamp {
    after(now, limits.idle).min(after(started_at, limits.max_lifespan))
}

pub fn refresh_worth_writing(
    stored: &UserSession,
    refreshed: &UserSession,
    now: Timestamp,
) -> bool {
    let left = refreshed
        .expires_at
        .signed_duration_since(now)
        .to_std()
        .unwrap_or_default();
    let step = REFRESH_WRITE_STEP.min(left.checked_div(REFRESH_WRITE_FRACTION).unwrap_or_default());
    refreshed.expires_at > stored.expires_at
        && after(stored.expires_at, step) <= refreshed.expires_at
}

const REFRESH_WRITE_STEP: Duration = Duration::from_secs(60);
const REFRESH_WRITE_FRACTION: u32 = 4;

fn after(time: Timestamp, duration: Duration) -> Timestamp {
    TimeDelta::from_std(duration)
        .ok()
        .and_then(|delta| time.checked_add_signed(delta))
        .unwrap_or(chrono::DateTime::<chrono::Utc>::MAX_UTC)
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};
    use kc_model::realm::{ClientSessionLimits, OfflineSessionLimits};
    use kc_model::{RealmId, TenantContext, TenantId, UserId, UserSessionId};

    use super::*;

    fn t(minutes: i64) -> Timestamp {
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap() + TimeDelta::minutes(minutes)
    }

    fn settings() -> SessionSettings {
        SessionSettings {
            sso: SessionLimits {
                idle: Duration::from_secs(30 * 60),
                max_lifespan: Duration::from_secs(120 * 60),
            },
            remember_me: RememberMe::Enabled(SessionLimits {
                idle: Duration::from_secs(24 * 60 * 60),
                max_lifespan: Duration::from_secs(7 * 24 * 60 * 60),
            }),
            offline: OfflineSessionLimits {
                idle: Duration::from_secs(10 * 24 * 60 * 60),
                max_lifespan: None,
            },
            client: ClientSessionLimits {
                idle: Some(Duration::from_secs(5 * 60)),
                max_lifespan: None,
            },
            ..SessionSettings::default()
        }
    }

    #[test]
    fn online_sessions_stop_at_idle_or_max_lifespan() {
        let s = settings();
        assert_eq!(
            user_session_expiry(&s, SessionKind::Online, false, t(0), t(0)),
            t(30)
        );
        assert_eq!(
            user_session_expiry(&s, SessionKind::Online, false, t(0), t(100)),
            t(120)
        );
        assert_eq!(
            user_session_expiry(&s, SessionKind::Online, true, t(0), t(0)),
            t(24 * 60)
        );
        let without_remember_me = SessionSettings {
            remember_me: RememberMe::Disabled,
            ..settings()
        };
        assert_eq!(
            user_session_expiry(&without_remember_me, SessionKind::Online, true, t(0), t(0)),
            t(30)
        );
    }

    #[test]
    fn offline_sessions_only_idle_out_without_max_lifespan() {
        assert_eq!(
            user_session_expiry(&settings(), SessionKind::Offline, false, t(0), t(1000)),
            t(1000 + 10 * 24 * 60)
        );
    }

    #[test]
    fn client_sessions_never_outlive_their_user_session() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let session = UserSession::new(
            UserSessionId::generate(),
            realm,
            UserId::generate(),
            SessionKind::Online,
            t(0),
            t(30),
        );
        assert_eq!(
            client_session_expiry(&settings(), &session, t(0), t(0)),
            t(5)
        );
        let short = UserSession {
            expires_at: t(3),
            ..session
        };
        assert_eq!(client_session_expiry(&settings(), &short, t(0), t(0)), t(3));
    }

    #[test]
    fn refreshes_are_written_once_the_expiry_moved_a_minute_or_a_quarter_of_what_is_left() {
        let realm = TenantContext::new(TenantId::generate()).realm(RealmId::generate());
        let stored = UserSession::new(
            UserSessionId::generate(),
            realm,
            UserId::generate(),
            SessionKind::Online,
            t(0),
            t(30),
        );
        let seconds = |s: i64| t(0) + TimeDelta::seconds(s);
        let refreshed = |now: Timestamp, expires_at: Timestamp| {
            (now, stored.clone().refreshed(now, expires_at))
        };
        let written = |(now, session): (Timestamp, UserSession)| {
            refresh_worth_writing(&stored, &session, now)
        };
        assert!(!written(refreshed(
            seconds(30),
            t(30) + TimeDelta::seconds(30)
        )));
        assert!(written(refreshed(seconds(60), t(31))));
        assert!(written(refreshed(
            t(29) + TimeDelta::seconds(40),
            t(30) + TimeDelta::seconds(20)
        )));
        assert!(!written(refreshed(t(30), t(30))));
    }
}
