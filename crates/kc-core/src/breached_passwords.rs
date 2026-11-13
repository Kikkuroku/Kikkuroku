//! Passwords that appeared in known breaches, as a source outside the server tells; asked only
//! for realms whose policy refuses them.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_model::realm::PasswordPolicy;

use crate::password_policy::PolicyViolation;

/// Tells whether a password appeared in known breaches.
#[async_trait]
pub trait BreachedPasswords: Send + Sync {
    /// Whether `password` appeared in a breach; `None` when the source cannot tell, e.g. while
    /// it is unreachable.
    async fn breached(&self, password: &str) -> Option<bool>;
}

/// No source: it never tells.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoBreachSource;

#[async_trait]
impl BreachedPasswords for NoBreachSource {
    async fn breached(&self, _: &str) -> Option<bool> {
        None
    }
}

/// The source a server asks, [`NoBreachSource`] unless one is set.
#[derive(Clone)]
pub struct BreachSource(Arc<dyn BreachedPasswords>);

impl BreachSource {
    pub fn new(source: Arc<dyn BreachedPasswords>) -> Self {
        Self(source)
    }

    pub fn get(&self) -> &dyn BreachedPasswords {
        self.0.as_ref()
    }
}

impl Default for BreachSource {
    fn default() -> Self {
        Self(Arc::new(NoBreachSource))
    }
}

impl fmt::Debug for BreachSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BreachSource").finish_non_exhaustive()
    }
}

/// [`PolicyViolation::Breached`] when `policy` refuses breached passwords and `source` says
/// `password` appeared in a breach. A source that cannot tell lets the password through.
pub async fn breach_violation(
    policy: &PasswordPolicy,
    source: &dyn BreachedPasswords,
    password: &str,
) -> Option<PolicyViolation> {
    if !policy.not_breached {
        return None;
    }
    match source.breached(password).await {
        Some(breached) => breached.then_some(PolicyViolation::Breached),
        None => {
            tracing::warn!("no source told whether a new password was breached; it is accepted");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEAKED: &str = "leaked-password";

    struct Leaks;

    #[async_trait]
    impl BreachedPasswords for Leaks {
        async fn breached(&self, password: &str) -> Option<bool> {
            Some(password == LEAKED)
        }
    }

    #[tokio::test]
    async fn breached_passwords_are_refused_where_the_policy_asks_and_a_source_tells() {
        let policy = PasswordPolicy {
            not_breached: true,
            ..PasswordPolicy::default()
        };
        assert_eq!(
            breach_violation(&policy, &Leaks, LEAKED).await,
            Some(PolicyViolation::Breached)
        );
        assert_eq!(breach_violation(&policy, &Leaks, "other").await, None);
        assert_eq!(
            breach_violation(&policy, &NoBreachSource, LEAKED).await,
            None,
            "a source that cannot tell lets it through"
        );
        assert_eq!(
            breach_violation(&PasswordPolicy::default(), &Leaks, LEAKED).await,
            None
        );
    }
}
