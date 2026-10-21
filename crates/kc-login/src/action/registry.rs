use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;
use kc_crypto::{KeyRing, UnverifiedJws};
use kc_oidc::verify;

use super::kind::{ActionKind, Applied, LinkContext};
use super::kinds::{ExecuteActionsLink, ResetCredentialsLink, VerifyEmailLink};
use super::token::{ActionToken, LinkClaims};
use crate::error::LoginResult;

/// An action token whose signature and kind were verified; expiry and issuer are left to check.
#[async_trait]
pub trait VerifiedLink: Send + Sync {
    fn claims(&self) -> &LinkClaims;

    /// Whether the link only works while the login it was sent from goes on.
    fn needs_login(&self) -> bool;

    async fn apply(&self, ctx: LinkContext<'_>) -> LoginResult<Applied>;
}

#[async_trait]
impl<K: ActionKind> VerifiedLink for ActionToken<K> {
    fn claims(&self) -> &LinkClaims {
        &self.link
    }

    fn needs_login(&self) -> bool {
        self.kind.needs_login()
    }

    async fn apply(&self, ctx: LinkContext<'_>) -> LoginResult<Applied> {
        self.kind.apply(ctx).await
    }
}

type Verifier = fn(&str, &KeyRing) -> Option<Box<dyn VerifiedLink>>;

/// The kinds of action links the server opens, by their tokens' `typ`.
#[derive(Clone, Default)]
pub struct ActionTokens {
    kinds: BTreeMap<&'static str, Verifier>,
}

impl ActionTokens {
    /// E-mail verification, credential reset and execute-actions links.
    pub fn built_in() -> Self {
        Self::default()
            .with::<VerifyEmailLink>()
            .with::<ResetCredentialsLink>()
            .with::<ExecuteActionsLink>()
    }

    #[must_use]
    pub fn with<K: ActionKind>(self) -> Self {
        Self {
            kinds: self
                .kinds
                .into_iter()
                .chain([(K::TYPE, verified::<K> as Verifier)])
                .collect(),
        }
    }

    /// `token` with its signature verified against `keys`, when its kind is known here.
    pub fn verify(&self, token: &str, keys: &KeyRing) -> Option<Box<dyn VerifiedLink>> {
        let jws = UnverifiedJws::parse(token).ok()?;
        let kind = self.kinds.get(jws.header().typ.as_deref()?)?;
        kind(token, keys)
    }
}

fn verified<K: ActionKind>(token: &str, keys: &KeyRing) -> Option<Box<dyn VerifiedLink>> {
    verify::<ActionToken<K>>(token, keys)
        .ok()
        .map(|token| Box::new(token) as Box<dyn VerifiedLink>)
}

impl fmt::Debug for ActionTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionTokens")
            .field("kinds", &self.kinds.keys().collect::<Vec<_>>())
            .finish()
    }
}
