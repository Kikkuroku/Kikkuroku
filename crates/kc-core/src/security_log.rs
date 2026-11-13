//! Security events in the log, under one target operators route to their collector: refused
//! requests and forged login answers (OWASP ASVS 16.3). The request's span adds the route, the
//! request id, the tenant and realm, and the actor once the request authenticated.

use std::fmt::Display;

use tracing::Span;

/// The `tracing` target of security events.
pub const TARGET: &str = "security";

/// The request span's field naming who made the request: a user's id.
pub const ACTOR: &str = "actor";

/// What a security event is, its `kind` field.
pub mod kind {
    /// A request answered 401, 403 or 429.
    pub const REFUSED: &str = "refused";
    /// A login page answer posted from another origin.
    pub const FOREIGN_ORIGIN: &str = "foreign_origin";
    /// A login page answer carrying a form token its session did not issue.
    pub const FORGED_FORM: &str = "forged_form";
    /// A login session continued by a browser it is not bound to.
    pub const FOREIGN_BROWSER: &str = "foreign_browser";
}

/// Why a request was refused, as its answer tells the security log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(String);

impl Refusal {
    pub fn new(reason: impl Into<String>) -> Self {
        Self(reason.into())
    }

    pub fn reason(&self) -> &str {
        &self.0
    }
}

/// Records `actor` on the current request's span.
pub fn record_actor(actor: &impl Display) {
    Span::current().record(ACTOR, tracing::field::display(actor));
}

/// Logs a security event of `kind` within the current request.
pub fn record(kind: &'static str) {
    tracing::info!(target: TARGET, kind, "security event");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_keep_their_reason() {
        assert_eq!(
            Refusal::new("error-realm-admin-only").reason(),
            "error-realm-admin-only"
        );
    }
}
