//! Step-up authentication at resource servers (RFC 9470): whether a token's session
//! authenticated the user recently and strongly enough, and the challenge asking the client
//! for a token of a newer authentication when it did not.

use std::time::Duration;

use chrono::TimeDelta;
use kc_model::{AcrLevels, AcrValue, SessionOrigin, Timestamp, UserSession};

use crate::vocabulary::{challenge, param, scheme};

/// Whether `session` is a login of this server that authenticated the user at most `max_age`
/// before `now` and, when `level` is set, reached the level `levels` map it to within that
/// time. Sessions grants started (JWT bearer, CIBA, impersonation, token exchange) never count.
pub fn stepped_up(
    session: Option<&UserSession>,
    max_age: Duration,
    level: Option<&AcrValue>,
    levels: &AcrLevels,
    now: Timestamp,
) -> bool {
    let Some(session) = session.filter(|session| session.origin == SessionOrigin::Login) else {
        return false;
    };
    let recent = TimeDelta::from_std(max_age)
        .is_ok_and(|max_age| now.signed_duration_since(session.authenticated_at) <= max_age);
    let leveled = level.is_none_or(|acr| {
        levels
            .level_of(acr)
            .is_some_and(|level| session.assurance.levels.holds(level, max_age, now))
    });
    recent && leveled
}

/// The `WWW-Authenticate` value asking for an authentication at most `max_age` old, reaching
/// `acr` when set.
pub fn challenge(max_age: Duration, acr: Option<&AcrValue>) -> String {
    let quoted = |name: &str, value: &str| {
        [
            name,
            challenge::ASSIGNMENT,
            challenge::QUOTE,
            value,
            challenge::QUOTE,
        ]
        .concat()
    };
    let parameters = [
        Some(quoted(
            challenge::ERROR,
            challenge::INSUFFICIENT_USER_AUTHENTICATION,
        )),
        Some(quoted(param::MAX_AGE, &max_age.as_secs().to_string())),
        acr.map(|acr| quoted(param::ACR_VALUES, acr.as_str())),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(challenge::PARAMETER_SEPARATOR);
    [scheme::BEARER, challenge::SCHEME_SEPARATOR, &parameters].concat()
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_model::{
        Assurance, AuthenticationLevel, RealmId, SessionKind, TenantContext, TenantId, UserId,
        UserSessionId,
    };

    use super::*;

    const FIVE_MINUTES: Duration = Duration::from_secs(300);

    fn session(authenticated_minutes_ago: i64, origin: SessionOrigin) -> UserSession {
        let now = Utc::now();
        let started = now - TimeDelta::hours(1);
        let authenticated_at = now - TimeDelta::minutes(authenticated_minutes_ago);
        UserSession {
            authenticated_at,
            origin,
            assurance: Assurance::default()
                .with_level(AuthenticationLevel::new(1), authenticated_at),
            ..UserSession::new(
                UserSessionId::generate(),
                TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
                UserId::generate(),
                SessionKind::Online,
                started,
                started + TimeDelta::hours(8),
            )
        }
    }

    #[test]
    fn only_recent_logins_reaching_the_level_are_stepped_up() {
        let now = Utc::now();
        let levels = AcrLevels::default();
        let recent = session(1, SessionOrigin::Login);
        assert!(stepped_up(Some(&recent), FIVE_MINUTES, None, &levels, now));
        let old = session(10, SessionOrigin::Login);
        assert!(!stepped_up(Some(&old), FIVE_MINUTES, None, &levels, now));
        let granted = session(1, SessionOrigin::Grant);
        assert!(!stepped_up(
            Some(&granted),
            FIVE_MINUTES,
            None,
            &levels,
            now
        ));
        assert!(!stepped_up(None, FIVE_MINUTES, None, &levels, now));

        let one = AcrValue::from(AuthenticationLevel::new(1));
        let two = AcrValue::from(AuthenticationLevel::new(2));
        assert!(stepped_up(
            Some(&recent),
            FIVE_MINUTES,
            Some(&one),
            &levels,
            now
        ));
        assert!(!stepped_up(
            Some(&recent),
            FIVE_MINUTES,
            Some(&two),
            &levels,
            now
        ));
    }

    #[test]
    fn challenges_name_the_age_and_the_level_asked_for() {
        assert_eq!(
            challenge(FIVE_MINUTES, None),
            r#"Bearer error="insufficient_user_authentication", max_age="300""#
        );
        let gold = AcrValue::parse("gold").unwrap();
        assert_eq!(
            challenge(FIVE_MINUTES, Some(&gold)),
            r#"Bearer error="insufficient_user_authentication", max_age="300", acr_values="gold""#
        );
    }
}
