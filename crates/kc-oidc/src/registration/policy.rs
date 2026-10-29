use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use async_trait::async_trait;
use futures::{StreamExt, TryStreamExt, stream};
use kc_model::realm::{AllowedScopes, HostCheck, RegistrationPolicy, TrustedHost, TrustedHosts};
use kc_model::{Client, ClientScopeId, DomainName, Realm};
use kc_storage::TenantTransaction;
use url::Url;

use crate::error::{OAuthResult, Reason};
use crate::vocabulary::registration as refusal;

/// Resolves the host names of trusted hosts; DNS stays at the edge.
#[async_trait]
pub trait HostResolver: Send + Sync {
    /// The addresses `name` resolves to; none when it does not resolve.
    async fn addresses(&self, name: &DomainName) -> Vec<IpAddr>;
}

/// Resolves no names: senders are trusted by address only.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoHostResolution;

#[async_trait]
impl HostResolver for NoHostResolution {
    async fn addresses(&self, _: &DomainName) -> Vec<IpAddr> {
        Vec::new()
    }
}

/// What a request to the registration endpoint does.
#[derive(Debug, Clone, Copy)]
pub(super) enum Action<'a> {
    Register(&'a Client),
    /// `before` as stored, `after` as the request leaves it.
    Update {
        before: &'a Client,
        after: &'a Client,
    },
    View,
    Delete,
}

/// A request to the registration endpoint as policies see it.
#[derive(Clone, Copy)]
pub(super) struct PolicyRequest<'a> {
    pub(super) tx: &'a dyn TenantTransaction,
    pub(super) realm: &'a Realm,
    /// The address the request came from.
    pub(super) sender: Option<IpAddr>,
    pub(super) resolver: &'a dyn HostResolver,
    pub(super) action: Action<'a>,
}

/// Refuses `request` when one of `policies` does.
pub(super) async fn check(
    policies: &[RegistrationPolicy],
    request: &PolicyRequest<'_>,
) -> OAuthResult<()> {
    stream::iter(policies)
        .map(Ok)
        .try_for_each(|policy| async move { rule(policy).check(request).await })
        .await
}

/// `client` as `policies` have a newly registered client stored.
pub(super) fn registered(policies: &[RegistrationPolicy], client: Client) -> Client {
    policies
        .iter()
        .fold(client, |client, policy| rule(policy).registered(client))
}

#[async_trait]
trait RegistrationRule: Send + Sync {
    /// Refuses `request`.
    async fn check(&self, request: &PolicyRequest<'_>) -> OAuthResult<()> {
        let _ = request;
        Ok(())
    }

    /// A newly registered client as the policy has it stored.
    fn registered(&self, client: Client) -> Client {
        client
    }
}

fn rule(policy: &RegistrationPolicy) -> Box<dyn RegistrationRule + '_> {
    match policy {
        RegistrationPolicy::TrustedHosts(hosts) => Box::new(TrustedHostsRule(hosts)),
        RegistrationPolicy::ConsentRequired => Box::new(ConsentRequired),
        RegistrationPolicy::FullScopeDisabled => Box::new(FullScopeDisabled),
        RegistrationPolicy::ClientDisabled => Box::new(ClientDisabled),
        RegistrationPolicy::MaxClients { limit } => Box::new(MaxClients(limit.get())),
        RegistrationPolicy::AllowedScopes(scopes) => Box::new(AllowedScopesRule(scopes)),
    }
}

fn refused(reason: impl Into<String>) -> crate::OAuthError {
    Reason::RegistrationRefused(reason.into()).into()
}

struct TrustedHostsRule<'a>(&'a TrustedHosts);

#[async_trait]
impl RegistrationRule for TrustedHostsRule<'_> {
    async fn check(&self, request: &PolicyRequest<'_>) -> OAuthResult<()> {
        if self.0.checks.contains(&HostCheck::Sender) && !self.trusts_sender(request).await {
            return Err(refused(refusal::UNTRUSTED_SENDER));
        }
        let client = match request.action {
            Action::Register(client) | Action::Update { after: client, .. } => client,
            Action::View | Action::Delete => return Ok(()),
        };
        if !self.0.checks.contains(&HostCheck::ClientUris) {
            return Ok(());
        }
        client_urls(client)
            .find(|url| {
                !url.host()
                    .is_some_and(|host| self.0.hosts.iter().any(|trusted| trusted.covers(&host)))
            })
            .map_or(Ok(()), |url| {
                Err(refused([refusal::UNTRUSTED_URI, url.as_str()].concat()))
            })
    }
}

impl TrustedHostsRule<'_> {
    /// Whether the sender's address is trusted, or one of a trusted name.
    async fn trusts_sender(&self, request: &PolicyRequest<'_>) -> bool {
        let Some(sender) = request.sender else {
            return false;
        };
        let by_address = self
            .0
            .hosts
            .iter()
            .any(|host| matches!(host, TrustedHost::Address(address) if *address == sender));
        by_address
            || stream::iter(&self.0.hosts)
                .filter_map(|host| async move {
                    match host {
                        TrustedHost::Name(name) => Some(name),
                        TrustedHost::Address(_) | TrustedHost::Subdomains(_) => None,
                    }
                })
                .any(|name| async move { request.resolver.addresses(name).await.contains(&sender) })
                .await
    }
}

/// The URLs a client registers: redirect URIs and the URLs of its pages and logout.
fn client_urls(client: &Client) -> impl Iterator<Item = &Url> {
    let oidc = client.oidc();
    let redirects = oidc.into_iter().flat_map(|oidc| {
        oidc.redirect_uris
            .iter()
            .chain(&oidc.post_logout_redirect_uris)
    });
    let logout = oidc.into_iter().flat_map(|oidc| {
        oidc.frontchannel_logout_url
            .iter()
            .chain(oidc.backchannel_logout.iter().map(|logout| &logout.url))
    });
    client
        .root_url
        .iter()
        .chain(&client.home_url)
        .chain(redirects)
        .chain(logout)
}

struct ConsentRequired;

impl RegistrationRule for ConsentRequired {
    fn registered(&self, client: Client) -> Client {
        Client {
            consent_required: true,
            ..client
        }
    }
}

struct FullScopeDisabled;

impl RegistrationRule for FullScopeDisabled {
    fn registered(&self, client: Client) -> Client {
        Client {
            full_scope_allowed: false,
            ..client
        }
    }
}

struct ClientDisabled;

impl RegistrationRule for ClientDisabled {
    fn registered(&self, client: Client) -> Client {
        Client {
            enabled: false,
            ..client
        }
    }
}

struct MaxClients(u32);

#[async_trait]
impl RegistrationRule for MaxClients {
    async fn check(&self, request: &PolicyRequest<'_>) -> OAuthResult<()> {
        let Action::Register(_) = request.action else {
            return Ok(());
        };
        let count = request.tx.clients().count(request.realm.context()).await?;
        if count < u64::from(self.0) {
            Ok(())
        } else {
            Err(refused(refusal::TOO_MANY_CLIENTS))
        }
    }
}

struct AllowedScopesRule<'a>(&'a AllowedScopes);

#[async_trait]
impl RegistrationRule for AllowedScopesRule<'_> {
    async fn check(&self, request: &PolicyRequest<'_>) -> OAuthResult<()> {
        let (client, before) = match request.action {
            Action::Register(client) => (client, None),
            Action::Update { before, after } => (after, Some(before)),
            Action::View | Action::Delete => return Ok(()),
        };
        let added: BTreeSet<ClientScopeId> = client
            .client_scopes
            .keys()
            .filter(|id| before.is_none_or(|before| !before.client_scopes.contains_key(id)))
            .copied()
            .collect();
        if added.is_empty() {
            return Ok(());
        }
        let names: BTreeMap<ClientScopeId, String> = request
            .tx
            .client_scopes()
            .list(request.realm.context())
            .await?
            .into_iter()
            .map(|scope| (scope.id, scope.name.to_string()))
            .collect();
        let allowed = |id: &ClientScopeId| {
            (self.0.realm_defaults && request.realm.defaults.client_scopes.contains_key(id))
                || names.get(id).is_some_and(|name| {
                    self.0.scopes.iter().any(|allowed| allowed.as_str() == name)
                })
        };
        added.iter().find(|id| !allowed(id)).map_or(Ok(()), |id| {
            let name = names.get(id).map_or_else(|| id.to_string(), Clone::clone);
            Err(refused(
                [refusal::SCOPE_NOT_ALLOWED, name.as_str()].concat(),
            ))
        })
    }
}
