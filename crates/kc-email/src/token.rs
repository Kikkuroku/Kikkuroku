use async_trait::async_trait;
use kc_model::Secret;
use kc_model::realm::SmtpTokenGrant;

use crate::error::{EmailError, EmailErrorKind, EmailResult};

/// Whether a token may come from a cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renewal {
    Cached,
    /// A new token, e.g. because the server refused the cached one.
    Fresh,
}

/// Obtains the access tokens `XOAUTH2` authenticates with.
#[async_trait]
pub trait SmtpTokens: Send + Sync {
    async fn token(&self, grant: &SmtpTokenGrant, renewal: Renewal) -> EmailResult<Secret>;
}

/// Obtains no tokens, so mail settings with `XOAUTH2` cannot be used.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSmtpTokens;

#[async_trait]
impl SmtpTokens for NoSmtpTokens {
    async fn token(&self, _: &SmtpTokenGrant, _: Renewal) -> EmailResult<Secret> {
        Err(EmailError::new(EmailErrorKind::Configuration, NO_TOKENS))
    }
}

const NO_TOKENS: &str = "the server obtains no OAuth 2.0 tokens for SMTP";
