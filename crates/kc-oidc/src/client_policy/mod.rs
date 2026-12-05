//! Client policies: conditions select clients and requests, the executors of the selected
//! profiles enforce what the profiles demand.

mod binding;
mod clients;
mod encryption;
mod executor;
mod requests;
mod resources;
mod rotation;
mod selection;
mod uris;

use kc_model::realm::UpdaterContext;
use kc_model::{AuthorizationRequest, Client, GrantType, Realm, SecretHash, Timestamp};
use kc_storage::TenantTransaction;
use url::Url;

use crate::authorize::RequestForm;
use crate::error::{OAuthResult, Reason};

use self::executor::rule;
use self::selection::{executors, facts};

/// What a request does that client policies look at.
#[derive(Debug, Clone, Copy)]
pub enum PolicyEvent<'a> {
    /// `client` about to be registered or updated, as it would be stored.
    Configure {
        client: &'a Client,
        context: UpdaterContext,
    },
    /// An authorization request; `pushed` when it came through PAR, and in the `form` it
    /// reached the server in (for a pushed one: was pushed in).
    Authorize {
        client: &'a Client,
        request: &'a AuthorizationRequest,
        pushed: bool,
        form: RequestForm,
    },
    /// An authorization request being pushed (PAR), in the `form` it comes in.
    PushedRequest {
        client: &'a Client,
        request: &'a AuthorizationRequest,
        form: RequestForm,
    },
    /// A token request; `dpop` when it proved a DPoP key, `certificate` when it came with a TLS
    /// client certificate, `resources` when it names resource servers (`resource`).
    Token {
        client: &'a Client,
        grant: GrantType,
        dpop: bool,
        certificate: bool,
        resources: bool,
    },
    /// An RP-initiated logout naming `client`, with the post-logout redirect URI it asks for.
    Logout {
        client: &'a Client,
        redirect: Option<&'a Url>,
    },
    /// A request by which `client` gives up a token: revocation (RFC 7009) or logout with a
    /// refresh token. `dpop` when it proved a DPoP key and `certificate` when it came with a TLS
    /// client certificate, each matching the token's binding if it has one.
    Revocation {
        client: &'a Client,
        dpop: bool,
        certificate: bool,
    },
}

impl PolicyEvent<'_> {
    fn client(&self) -> &Client {
        match self {
            Self::Configure { client, .. }
            | Self::Authorize { client, .. }
            | Self::PushedRequest { client, .. }
            | Self::Token { client, .. }
            | Self::Logout { client, .. }
            | Self::Revocation { client, .. } => client,
        }
    }

    /// The authorization request of an authorization or pushed request.
    fn authorization_request(&self) -> Option<&AuthorizationRequest> {
        match self {
            Self::Authorize { request, .. } | Self::PushedRequest { request, .. } => Some(request),
            Self::Configure { .. }
            | Self::Token { .. }
            | Self::Logout { .. }
            | Self::Revocation { .. } => None,
        }
    }
}

/// A registration or update as executors set its client up.
#[derive(Debug, Clone, Copy)]
pub struct Setup<'a> {
    pub context: UpdaterContext,
    pub now: Timestamp,
    /// A secret executors may give the client in place of its own.
    pub fresh_secret: &'a SecretHash,
}

/// `client` set up as the profiles the realm's policies apply to its registration or update
/// demand, when those profiles let it be stored.
pub async fn configured(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    client: Client,
    setup: Setup<'_>,
) -> OAuthResult<Client> {
    let facts = facts(tx, realm, &client).await?;
    let selecting = PolicyEvent::Configure {
        client: &client,
        context: setup.context,
    };
    let executors = executors(realm, &selecting, &facts);
    let client = executors.iter().fold(client, |client, executor| {
        rule(executor).configured(client, &setup)
    });
    let event = PolicyEvent::Configure {
        client: &client,
        context: setup.context,
    };
    executors
        .iter()
        .try_for_each(|executor| rule(executor).check(&event))
        .map_err(|reason| Reason::InvalidClientMetadata(reason.to_owned()))?;
    Ok(client)
}

/// Refuses `event` when a profile the realm's policies apply to it does.
pub async fn enforce(
    tx: &dyn TenantTransaction,
    realm: &Realm,
    event: PolicyEvent<'_>,
) -> OAuthResult<()> {
    if realm.client_policies.policies.is_empty() {
        return Ok(());
    }
    let facts = facts(tx, realm, event.client()).await?;
    executors(realm, &event, &facts)
        .iter()
        .try_for_each(|executor| rule(executor).check(&event))
        .map_err(|reason| Reason::PolicyViolation(reason).into())
}
