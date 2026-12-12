use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use kc_authn::Message;
use kc_core::user_profile::ValidatorRegistry;
use kc_federation::Federations;
use kc_model::{Alias, Email, EventKind, Realm, StringMap, Timestamp, User};
use kc_storage::TenantTransaction;
use serde::Serialize;
use serde::de::DeserializeOwned;
use url::Url;

use crate::error::LoginResult;

/// A kind of action link: the claims its token carries besides the
/// [`LinkClaims`](super::LinkClaims), and what opening it does.
#[async_trait]
pub trait ActionKind: Serialize + DeserializeOwned + Send + Sync + 'static {
    /// `typ` of the kind's tokens.
    const TYPE: &'static str;

    /// How long the realm lets the kind's tokens live.
    fn lifespan(realm: &Realm) -> Duration;

    /// Whether the link only works while the login it was sent from goes on.
    fn needs_login(&self) -> bool {
        false
    }

    /// The e-mail address the link acts on, for the page that asks before opening it.
    fn address(&self) -> Option<&Email> {
        None
    }

    /// Applies the link for the user the token names; runs once the token was used up.
    async fn apply(&self, ctx: LinkContext<'_>) -> LoginResult<Applied>;
}

/// What a link is applied with.
#[derive(Clone, Copy)]
pub struct LinkContext<'a> {
    pub tx: &'a dyn TenantTransaction,
    pub realm: &'a Realm,
    /// The user profile's validators, custom ones included.
    pub validators: &'a ValidatorRegistry,
    /// The kinds of user federation provider, which may own parts of the user.
    pub federations: &'a Federations,
    pub user: &'a User,
    pub now: Timestamp,
    /// The login the link was sent from goes on in this browser.
    pub resumable: bool,
}

impl fmt::Debug for LinkContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkContext")
            .field("user", &self.user.id)
            .field("resumable", &self.resumable)
            .finish_non_exhaustive()
    }
}

/// How the browser goes on after a link was applied, and the event to record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub then: Continuation,
    pub event: Option<EventKind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Continuation {
    /// The link's work is done; the user is told `message`.
    Done(Message),
    /// The login the link was sent from goes on with `notes` added to its session; it moves
    /// to this browser when it ran in another one.
    Resume { notes: StringMap },
    /// The user completes `actions` in a session of their own, which ends with a page that
    /// links `back`, without signing them in.
    RunActions { actions: BTreeSet<Alias>, back: Url },
}
