use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;
use kc_crypto::{KeyRing, UnverifiedJws};
use kc_model::Email;
use kc_oidc::impersonation::ImpersonationToken;
use kc_oidc::{TokenClaims, verify};

use super::invitation::InvitationToken;
use super::kind::{ActionKind, Applied, LinkContext};
use super::kinds::{
    ExecuteActionsLink, ResetCredentialsLink, UpdateEmailLink, VerifyAccountLink, VerifyEmailLink,
};
use super::token::{ActionToken, LinkClaims};
use crate::error::LoginResult;
use crate::service::{Browser, Login, LoginService};

/// An action token whose signature and kind were verified; expiry and issuer are left to check.
#[async_trait]
pub trait VerifiedLink: Send + Sync {
    fn claims(&self) -> &LinkClaims;

    /// Whether the link only works while the login it was sent from goes on.
    fn needs_login(&self) -> bool;

    /// The e-mail address the link acts on.
    fn address(&self) -> Option<&Email>;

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

    fn address(&self) -> Option<&Email> {
        self.kind.address()
    }

    async fn apply(&self, ctx: LinkContext<'_>) -> LoginResult<Applied> {
        self.kind.apply(ctx).await
    }
}

/// A link whose token was verified; opening it does what the link is for. Tokens of user links
/// ([`VerifiedLink`]) and of invitations open differently.
#[async_trait]
pub(crate) trait OpenedLink: Send + Sync {
    /// Opens the link carrying `key`; `confirmed` when the user confirmed opening it here.
    async fn open(
        &self,
        service: &LoginService,
        browser: Browser<'_>,
        key: &str,
        confirmed: bool,
    ) -> LoginResult<Login>;
}

#[async_trait]
impl<K: ActionKind> OpenedLink for ActionToken<K> {
    async fn open(
        &self,
        service: &LoginService,
        browser: Browser<'_>,
        key: &str,
        confirmed: bool,
    ) -> LoginResult<Login> {
        Box::pin(service.open_user_link(browser, self, key, confirmed)).await
    }
}

type Verifier = fn(&str, &KeyRing) -> Option<Box<dyn OpenedLink>>;

/// The kinds of action links the server opens, by their tokens' `typ`.
#[derive(Clone, Default)]
pub struct ActionTokens {
    kinds: BTreeMap<&'static str, Verifier>,
}

impl ActionTokens {
    /// E-mail verification, credential reset, execute-actions, organization invitation
    /// and impersonation links.
    pub fn built_in() -> Self {
        Self::default()
            .with::<VerifyEmailLink>()
            .with::<UpdateEmailLink>()
            .with::<ResetCredentialsLink>()
            .with::<VerifyAccountLink>()
            .with::<ExecuteActionsLink>()
            .verifying(InvitationToken::TYPE, verified::<InvitationToken>)
            .verifying(ImpersonationToken::TYPE, verified::<ImpersonationToken>)
    }

    /// Also opens user links of the kind `K`.
    #[must_use]
    pub fn with<K: ActionKind>(self) -> Self {
        self.verifying(K::TYPE, verified::<ActionToken<K>>)
    }

    fn verifying(self, typ: &'static str, verifier: Verifier) -> Self {
        Self {
            kinds: self.kinds.into_iter().chain([(typ, verifier)]).collect(),
        }
    }

    /// `token` with its signature verified against `keys`, when its kind is known here.
    pub(crate) fn verify(&self, token: &str, keys: &KeyRing) -> Option<Box<dyn OpenedLink>> {
        let jws = UnverifiedJws::parse(token).ok()?;
        let kind = self.kinds.get(jws.header().typ.as_deref()?)?;
        kind(token, keys)
    }
}

fn verified<T: TokenClaims + OpenedLink + 'static>(
    token: &str,
    keys: &KeyRing,
) -> Option<Box<dyn OpenedLink>> {
    verify::<T>(token, keys)
        .ok()
        .map(|token| Box::new(token) as Box<dyn OpenedLink>)
}

impl fmt::Debug for ActionTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionTokens")
            .field("kinds", &self.kinds.keys().collect::<Vec<_>>())
            .finish()
    }
}
