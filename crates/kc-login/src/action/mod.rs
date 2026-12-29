//! Action links: e-mailed URLs whose signed, single-use token lets the user do one thing, e.g.
//! verify their address or reset their credentials.

mod impersonation;
mod invitation;
mod kind;
mod kinds;
mod open;
mod registry;
mod token;

use std::collections::BTreeSet;

use kc_model::{Alias, Client, Realm, User};
use kc_oidc::{Issuer, OAuthResult};
use url::Url;

pub use self::invitation::InvitationToken;
pub use self::kind::{ActionKind, Applied, Continuation, LinkContext};
pub use self::kinds::{
    ExecuteActionsLink, ResetCredentialsLink, UpdateEmailLink, VerifyAccountLink, VerifyEmailLink,
};
pub(crate) use self::registry::OpenedLink;
pub use self::registry::{ActionTokens, VerifiedLink};
pub use self::token::{ActionToken, LinkClaims};

/// A link that lets `user` complete `actions` and then leads to `back`, for as long as their
/// address stays the one they have now; `None` unless `back` is one of `client`'s redirect
/// URIs.
pub fn execute_actions_link(
    issuer: &Issuer<'_>,
    realm: &Realm,
    client: &Client,
    user: &User,
    actions: BTreeSet<Alias>,
    back: Url,
) -> OAuthResult<Option<Url>> {
    let allowed = client
        .oidc()
        .is_some_and(|oidc| oidc.redirect_uris.contains(&back));
    if !allowed {
        return Ok(None);
    }
    let kind = ExecuteActionsLink {
        rqac: actions,
        reduri: back,
        eml: user.email_address().cloned(),
    };
    ActionToken::new(issuer, realm, user.id, client.client_id.clone(), kind)?
        .url(issuer)
        .map(Some)
}
