//! Which page of an authentication session a form answers, and the proof that the browser was
//! shown it.

use std::fmt;
use std::num::ParseIntError;
use std::str::FromStr;

use kc_crypto::{secret_mac, verify_secret_mac};
use kc_model::{AuthenticationSession, AuthenticationSessionId};

use crate::vocabulary::FORM_TOKEN_SEPARATOR;

/// A page of an authentication session: the session's version when the page was shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Step(u64);

impl Step {
    /// The page `session` shows now.
    pub fn of(session: &AuthenticationSession) -> Self {
        Self(session.version)
    }
}

impl FromStr for Step {
    type Err = ParseIntError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        raw.parse().map(Self)
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Proves that a form comes from a page shown to the browser the session belongs to: a MAC of
/// the session and the step, keyed with the hash of the browser's binding secret, which never
/// leaves the server.
#[derive(Clone, PartialEq, Eq)]
pub struct FormToken(String);

impl FormToken {
    /// The token a form carries.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The token of `session`'s page `step`.
    pub(crate) fn of(session: &AuthenticationSession, step: Step) -> Self {
        Self(secret_mac(
            session.browser.as_phc(),
            &message(session.id, step),
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn proves(&self, session: &AuthenticationSession, step: Step) -> bool {
        verify_secret_mac(
            session.browser.as_phc(),
            &message(session.id, step),
            &self.0,
        )
    }
}

impl fmt::Debug for FormToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FormToken(..)")
    }
}

fn message(session: AuthenticationSessionId, step: Step) -> String {
    [session.to_string(), step.to_string()].join(FORM_TOKEN_SEPARATOR)
}

/// A form posted for the page `step`, with the page's `token`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Posted {
    pub step: Step,
    pub token: FormToken,
}

/// How a posted form relates to the session it answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Freshness {
    /// It answers the page the session shows.
    Current,
    /// It answers an earlier page, e.g. after the browser went back.
    Stale,
    /// The session never showed the page it claims to answer.
    Forged,
}

impl Posted {
    pub(crate) fn freshness(&self, session: &AuthenticationSession) -> Freshness {
        if !self.token.proves(session, self.step) {
            Freshness::Forged
        } else if self.step == Step::of(session) {
            Freshness::Current
        } else {
            Freshness::Stale
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use kc_crypto::hash_secret;
    use kc_model::{AuthorizationRequest, ClientId, RealmId, TenantContext, TenantId};
    use url::Url;

    use super::*;

    const BINDING: &str = "binding";
    const OTHER_BINDING: &str = "other binding";
    const REDIRECT_URI: &str = "https://app.example/cb";
    const NEXT_VERSION: u64 = 1;

    fn session(binding: &str) -> AuthenticationSession {
        let now = Utc::now();
        AuthenticationSession::new(
            AuthenticationSessionId::generate(),
            TenantContext::new(TenantId::generate()).realm(RealmId::generate()),
            hash_secret(binding),
            ClientId::generate(),
            AuthorizationRequest::openid_connect(Url::parse(REDIRECT_URI).unwrap()),
            now,
            now,
        )
    }

    fn posted(session: &AuthenticationSession) -> Posted {
        let step = Step::of(session);
        Posted {
            step,
            token: FormToken::of(session, step),
        }
    }

    #[test]
    fn forms_of_the_page_shown_are_current() {
        let session = session(BINDING);
        assert_eq!(posted(&session).freshness(&session), Freshness::Current);
    }

    #[test]
    fn forms_of_earlier_pages_are_stale() {
        let shown = session(BINDING);
        let moved_on = AuthenticationSession {
            version: NEXT_VERSION,
            ..shown.clone()
        };
        assert_eq!(posted(&shown).freshness(&moved_on), Freshness::Stale);
    }

    #[test]
    fn tokens_of_other_browsers_or_sessions_are_forged() {
        let session = session(BINDING);
        let other_browser = AuthenticationSession {
            browser: hash_secret(OTHER_BINDING),
            ..session.clone()
        };
        assert_eq!(
            posted(&other_browser).freshness(&session),
            Freshness::Forged
        );
        let other_session = AuthenticationSession {
            id: AuthenticationSessionId::generate(),
            ..session.clone()
        };
        assert_eq!(
            posted(&other_session).freshness(&session),
            Freshness::Forged
        );
        let claimed = Posted {
            step: Step(NEXT_VERSION),
            ..posted(&session)
        };
        assert_eq!(claimed.freshness(&session), Freshness::Forged);
    }
}
