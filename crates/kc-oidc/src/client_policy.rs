//! Client policies: conditions select clients and requests, the executors of the selected
//! profiles enforce what the profiles demand.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use chrono::TimeDelta;
use kc_model::realm::{
    AccessType, ClientAuthMethod, ClientPolicy, Condition, Executor, PolicyState,
    SignatureAlgorithm, UpdaterContext,
};
use kc_model::{
    AuthorizationRequest, CertificateBinding, Client, ClientAuthentication, ClientScope,
    ClientSecret, GrantType, JwksSource, Realm, RequestObjectRequirement, RoleContainer, RoleName,
    ScopeName, SecretHash, StoredSecret, Timestamp, WebOrigins,
};
use kc_storage::{Page, TenantTransaction};
use url::{Host, Url};

use crate::error::{OAuthResult, Reason};
use crate::vocabulary::client_policy as refusal;

const HTTPS: &str = "https";
const HTTP: &str = "http";

/// What a request does that client policies look at.
#[derive(Debug, Clone, Copy)]
pub enum PolicyEvent<'a> {
    /// `client` about to be registered or updated, as it would be stored.
    Configure {
        client: &'a Client,
        context: UpdaterContext,
    },
    /// An authorization request; `pushed` when it came through PAR.
    Authorize {
        client: &'a Client,
        request: &'a AuthorizationRequest,
        pushed: bool,
    },
    /// An authorization request being pushed (PAR).
    PushedRequest {
        client: &'a Client,
        request: &'a AuthorizationRequest,
    },
    /// A token request; `dpop` when it proved a DPoP key, `certificate` when it came with a TLS
    /// client certificate.
    Token {
        client: &'a Client,
        grant: GrantType,
        dpop: bool,
        certificate: bool,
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

/// What conditions look up besides the event: the realm's client scopes and the names of the
/// client's own roles, each loaded only when a policy selects by it.
#[derive(Debug, Default)]
struct Facts {
    scopes: Vec<ClientScope>,
    client_roles: BTreeSet<RoleName>,
}

async fn facts(tx: &dyn TenantTransaction, realm: &Realm, client: &Client) -> OAuthResult<Facts> {
    let selects_by = |wanted: fn(&Condition) -> bool| {
        realm
            .client_policies
            .policies
            .iter()
            .any(|policy| policy.conditions.iter().any(wanted))
    };
    let scopes = if selects_by(|condition| matches!(condition, Condition::ClientScopes { .. })) {
        tx.client_scopes().list(realm.context()).await?
    } else {
        Vec::new()
    };
    let client_roles = if selects_by(|condition| matches!(condition, Condition::ClientRoles { .. }))
    {
        tx.roles()
            .list(
                realm.context(),
                RoleContainer::Client(client.id),
                None,
                Page::ALL,
            )
            .await?
            .into_iter()
            .map(|role| role.name)
            .collect()
    } else {
        BTreeSet::new()
    };
    Ok(Facts {
        scopes,
        client_roles,
    })
}

/// The executors of the profiles (the realm's or built-in) of the enabled policies that select
/// `event`.
fn executors(realm: &Realm, event: &PolicyEvent<'_>, facts: &Facts) -> Vec<Executor> {
    let settings = &realm.client_policies;
    settings
        .policies
        .iter()
        .filter(|policy| selects(policy, event, facts))
        .flat_map(|policy| &policy.profiles)
        .filter_map(|name| settings.profile(name))
        .flat_map(|profile| profile.executors)
        .collect()
}

/// Enabled, no condition votes against, and one votes for.
fn selects(policy: &ClientPolicy, event: &PolicyEvent<'_>, facts: &Facts) -> bool {
    let votes: Vec<Vote> = policy
        .conditions
        .iter()
        .map(|condition| vote(condition, event, facts))
        .collect();
    policy.state == PolicyState::Enabled
        && !votes.contains(&Vote::Against)
        && votes.contains(&Vote::For)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Vote {
    For,
    Against,
    Abstain,
}

impl From<bool> for Vote {
    fn from(matches: bool) -> Self {
        if matches { Self::For } else { Self::Against }
    }
}

fn vote(condition: &Condition, event: &PolicyEvent<'_>, facts: &Facts) -> Vote {
    let client = event.client();
    match condition {
        Condition::AnyClient => Vote::For,
        Condition::Acr { values } => {
            event
                .authorization_request()
                .map_or(Vote::Abstain, |request| {
                    request
                        .acr
                        .values()
                        .iter()
                        .any(|value| values.contains(value))
                        .into()
                })
        }
        Condition::ClientRoles { roles } => facts
            .client_roles
            .iter()
            .any(|role| roles.contains(role))
            .into(),
        Condition::ClientAccessType { types } => types.contains(&access_type(client)).into(),
        Condition::GrantType { grant_types } => match event {
            PolicyEvent::Token { grant, .. } => grant_types.contains(grant).into(),
            PolicyEvent::Configure { .. }
            | PolicyEvent::Authorize { .. }
            | PolicyEvent::PushedRequest { .. }
            | PolicyEvent::Logout { .. }
            | PolicyEvent::Revocation { .. } => Vote::Abstain,
        },
        Condition::ClientScopes { scopes: named } => facts
            .scopes
            .iter()
            .filter(|scope| client.client_scopes.contains_key(&scope.id))
            .any(|scope| named.contains::<ScopeName>(&scope.name))
            .into(),
        Condition::UpdaterContext { contexts } => match event {
            PolicyEvent::Configure { context, .. } => contexts.contains(context).into(),
            PolicyEvent::Authorize { .. }
            | PolicyEvent::PushedRequest { .. }
            | PolicyEvent::Token { .. }
            | PolicyEvent::Logout { .. }
            | PolicyEvent::Revocation { .. } => Vote::Abstain,
        },
    }
}

fn access_type(client: &Client) -> AccessType {
    if client.is_public() {
        AccessType::Public
    } else {
        AccessType::Confidential
    }
}

/// One executor: how it sets clients up, and what it refuses.
trait PolicyExecutor {
    fn configured(&self, client: Client, _setup: &Setup<'_>) -> Client {
        client
    }

    /// The reason `event` is refused.
    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str>;
}

fn rule(executor: &Executor) -> Box<dyn PolicyExecutor + '_> {
    match executor {
        Executor::Pkce { auto_configure } => Box::new(Pkce(*auto_configure)),
        Executor::ClientAuthenticator { allowed } => Box::new(Authenticators(allowed)),
        Executor::SecureClientUris { allow_loopback } => Box::new(SecureUris(*allow_loopback)),
        Executor::PushedRequests { auto_configure } => Box::new(Pushed(*auto_configure)),
        Executor::Dpop { auto_configure } => Box::new(Dpop(*auto_configure)),
        Executor::HolderOfKey { auto_configure } => Box::new(HolderOfKey(*auto_configure)),
        Executor::RequestObjects { auto_configure } => Box::new(Objects(*auto_configure)),
        Executor::ConsentRequired { auto_configure } => Box::new(Consent(*auto_configure)),
        Executor::FullScopeDisabled { auto_configure } => Box::new(NoFullScope(*auto_configure)),
        Executor::ConfidentialClient => Box::new(Confidential),
        Executor::SignedResponses => Box::new(SignedResponses),
        Executor::SecureLogout { allow_frontchannel } => {
            Box::new(SecureLogout(*allow_frontchannel))
        }
        Executor::SecretRotation {
            lifespan,
            grace_period,
            renewal_window,
        } => Box::new(SecretRotation {
            lifespan: *lifespan,
            grace_period: *grace_period,
            renewal_window: *renewal_window,
        }),
        Executor::SigningAlgorithms { allowed, default } => Box::new(Algorithms {
            allowed,
            default: *default,
        }),
    }
}

/// `client` with its OpenID Connect settings changed by `change`.
fn with_oidc(
    client: Client,
    change: impl FnOnce(kc_model::OidcSettings) -> kc_model::OidcSettings,
) -> Client {
    match client.oidc().cloned() {
        Some(settings) => client.with_oidc(change(settings)),
        None => client,
    }
}

fn setting(client: &Client, holds: impl FnOnce(&kc_model::OidcSettings) -> bool) -> bool {
    client.oidc().is_some_and(holds)
}

fn required(holds: bool, reason: &'static str) -> Result<(), &'static str> {
    if holds { Ok(()) } else { Err(reason) }
}

struct Pkce(bool);

impl PolicyExecutor for Pkce {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        if self.0 {
            with_oidc(client, |settings| kc_model::OidcSettings {
                require_pkce: true,
                ..settings
            })
        } else {
            client
        }
    }

    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        match event {
            PolicyEvent::Configure { client, .. } => required(
                client.is_public() || setting(client, |settings| settings.require_pkce),
                refusal::PKCE,
            ),
            PolicyEvent::Authorize { request, .. } | PolicyEvent::PushedRequest { request, .. } => {
                required(
                    request
                        .oidc()
                        .is_some_and(|oidc| oidc.code_challenge.is_some()),
                    refusal::PKCE,
                )
            }
            PolicyEvent::Token { .. }
            | PolicyEvent::Logout { .. }
            | PolicyEvent::Revocation { .. } => Ok(()),
        }
    }
}

struct Authenticators<'a>(&'a BTreeSet<ClientAuthMethod>);

impl PolicyExecutor for Authenticators<'_> {
    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        if let PolicyEvent::Logout { .. } = event {
            return Ok(());
        }
        let method = match &event.client().authentication {
            ClientAuthentication::None => ClientAuthMethod::None,
            ClientAuthentication::ClientSecret(_) => ClientAuthMethod::ClientSecret,
            ClientAuthentication::PrivateKeyJwt(_) => ClientAuthMethod::PrivateKeyJwt,
            ClientAuthentication::TlsClientAuth(_) => ClientAuthMethod::TlsClientAuth,
            ClientAuthentication::SelfSignedTlsClientAuth(_) => {
                ClientAuthMethod::SelfSignedTlsClientAuth
            }
        };
        required(self.0.contains(&method), refusal::AUTHENTICATOR)
    }
}

struct SecureUris(bool);

impl SecureUris {
    fn secure(&self, uri: &Url) -> bool {
        let loopback = match uri.host() {
            Some(Host::Ipv4(address)) => IpAddr::V4(address).is_loopback(),
            Some(Host::Ipv6(address)) => IpAddr::V6(address).is_loopback(),
            Some(Host::Domain(_)) | None => false,
        };
        uri.scheme() == HTTPS || (self.0 && loopback && uri.scheme() == HTTP)
    }
}

impl PolicyExecutor for SecureUris {
    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        let secure = match event {
            PolicyEvent::Configure { client, .. } => {
                client_uris(client).iter().all(|uri| self.secure(uri))
            }
            PolicyEvent::Authorize { request, .. } | PolicyEvent::PushedRequest { request, .. } => {
                request
                    .oidc()
                    .is_none_or(|oidc| self.secure(&oidc.redirect_uri))
            }
            PolicyEvent::Logout { redirect, .. } => redirect.is_none_or(|uri| self.secure(uri)),
            PolicyEvent::Token { .. } | PolicyEvent::Revocation { .. } => true,
        };
        required(secure, refusal::CLIENT_URIS)
    }
}

/// Every URI `client` names: its pages, redirect and logout URIs, web origins, key and
/// notification endpoints.
fn client_uris(client: &Client) -> Vec<Url> {
    let keys = match &client.authentication {
        ClientAuthentication::PrivateKeyJwt(JwksSource::Url(url))
        | ClientAuthentication::SelfSignedTlsClientAuth(JwksSource::Url(url)) => Some(url),
        _ => None,
    };
    let settings = client.oidc();
    let origins = settings
        .into_iter()
        .flat_map(|settings| match &settings.web_origins {
            WebOrigins::Listed(origins) => origins
                .iter()
                .filter_map(|origin| Url::parse(origin.as_str()).ok())
                .collect(),
            WebOrigins::FromRedirectUris => Vec::new(),
        });
    [client.root_url.as_ref(), client.home_url.as_ref(), keys]
        .into_iter()
        .flatten()
        .chain(settings.into_iter().flat_map(|settings| {
            settings
                .redirect_uris
                .iter()
                .chain(&settings.post_logout_redirect_uris)
                .chain(&settings.frontchannel_logout_url)
                .chain(
                    settings
                        .backchannel_logout
                        .as_ref()
                        .map(|logout| &logout.url),
                )
                .chain(&settings.ciba.notification_endpoint)
        }))
        .cloned()
        .chain(origins)
        .collect()
}

struct Pushed(bool);

impl PolicyExecutor for Pushed {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        if self.0 {
            with_oidc(client, |settings| kc_model::OidcSettings {
                require_par: true,
                ..settings
            })
        } else {
            client
        }
    }

    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        match event {
            PolicyEvent::Configure { client, .. } => required(
                setting(client, |settings| settings.require_par),
                refusal::PUSHED,
            ),
            PolicyEvent::Authorize { pushed, .. } => required(*pushed, refusal::PUSHED),
            PolicyEvent::PushedRequest { .. }
            | PolicyEvent::Token { .. }
            | PolicyEvent::Logout { .. }
            | PolicyEvent::Revocation { .. } => Ok(()),
        }
    }
}

struct Dpop(bool);

impl PolicyExecutor for Dpop {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        if self.0 {
            with_oidc(client, |settings| kc_model::OidcSettings {
                require_dpop: true,
                ..settings
            })
        } else {
            client
        }
    }

    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        match event {
            PolicyEvent::Configure { client, .. } => required(
                setting(client, |settings| settings.require_dpop),
                refusal::DPOP,
            ),
            PolicyEvent::Token { dpop, .. } | PolicyEvent::Revocation { dpop, .. } => {
                required(*dpop, refusal::DPOP)
            }
            PolicyEvent::Authorize { .. }
            | PolicyEvent::PushedRequest { .. }
            | PolicyEvent::Logout { .. } => Ok(()),
        }
    }
}

struct HolderOfKey(bool);

impl PolicyExecutor for HolderOfKey {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        if self.0 {
            with_oidc(client, |settings| kc_model::OidcSettings {
                certificate_binding: CertificateBinding::Required,
                ..settings
            })
        } else {
            client
        }
    }

    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        match event {
            PolicyEvent::Configure { client, .. } => required(
                setting(client, |settings| {
                    settings.certificate_binding == CertificateBinding::Required
                }),
                refusal::HOLDER_OF_KEY,
            ),
            PolicyEvent::Token { certificate, .. }
            | PolicyEvent::Revocation { certificate, .. } => {
                required(*certificate, refusal::HOLDER_OF_KEY)
            }
            PolicyEvent::Authorize { .. }
            | PolicyEvent::PushedRequest { .. }
            | PolicyEvent::Logout { .. } => Ok(()),
        }
    }
}

struct Objects(bool);

impl PolicyExecutor for Objects {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        if self.0 {
            with_oidc(client, |settings| kc_model::OidcSettings {
                request_objects: kc_model::RequestObjects {
                    requirement: RequestObjectRequirement::Required,
                    ..settings.request_objects
                },
                ..settings
            })
        } else {
            client
        }
    }

    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        match event {
            PolicyEvent::Configure { client, .. } => required(
                setting(client, |settings| {
                    settings.request_objects.requirement == RequestObjectRequirement::Required
                }),
                refusal::REQUEST_OBJECTS,
            ),
            PolicyEvent::Authorize { .. }
            | PolicyEvent::PushedRequest { .. }
            | PolicyEvent::Token { .. }
            | PolicyEvent::Logout { .. }
            | PolicyEvent::Revocation { .. } => Ok(()),
        }
    }
}

struct Consent(bool);

impl PolicyExecutor for Consent {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        Client {
            consent_required: client.consent_required || self.0,
            ..client
        }
    }

    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        match event {
            PolicyEvent::Configure { client, .. } => {
                required(client.consent_required, refusal::CONSENT)
            }
            PolicyEvent::Authorize { .. }
            | PolicyEvent::PushedRequest { .. }
            | PolicyEvent::Token { .. }
            | PolicyEvent::Logout { .. }
            | PolicyEvent::Revocation { .. } => Ok(()),
        }
    }
}

struct NoFullScope(bool);

impl PolicyExecutor for NoFullScope {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        Client {
            full_scope_allowed: client.full_scope_allowed && !self.0,
            ..client
        }
    }

    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        match event {
            PolicyEvent::Configure { client, .. } => {
                required(!client.full_scope_allowed, refusal::FULL_SCOPE)
            }
            PolicyEvent::Authorize { .. }
            | PolicyEvent::PushedRequest { .. }
            | PolicyEvent::Token { .. }
            | PolicyEvent::Logout { .. }
            | PolicyEvent::Revocation { .. } => Ok(()),
        }
    }
}

struct Confidential;

impl PolicyExecutor for Confidential {
    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        match event {
            PolicyEvent::Logout { .. } | PolicyEvent::Revocation { .. } => Ok(()),
            _ => required(!event.client().is_public(), refusal::CONFIDENTIAL),
        }
    }
}

struct Algorithms<'a> {
    allowed: &'a BTreeSet<SignatureAlgorithm>,
    default: Option<SignatureAlgorithm>,
}

impl PolicyExecutor for Algorithms<'_> {
    fn configured(&self, client: Client, _: &Setup<'_>) -> Client {
        let Some(default) = self.default else {
            return client;
        };
        with_oidc(client, |settings| kc_model::OidcSettings {
            signature_algorithm: settings.signature_algorithm.or(Some(default)),
            authorization_response_algorithm: settings
                .authorization_response_algorithm
                .or(Some(default)),
            request_objects: kc_model::RequestObjects {
                signing_algorithm: settings.request_objects.signing_algorithm.or(Some(default)),
                ..settings.request_objects
            },
            ..settings
        })
    }

    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        let PolicyEvent::Configure { client, .. } = event else {
            return Ok(());
        };
        let allowed = client.oidc().is_none_or(|settings| {
            [
                settings.signature_algorithm,
                settings.authorization_response_algorithm,
                settings.request_objects.signing_algorithm,
            ]
            .into_iter()
            .flatten()
            .all(|algorithm| self.allowed.contains(&algorithm))
        });
        required(allowed, refusal::ALGORITHMS)
    }
}

struct SignedResponses;

impl PolicyExecutor for SignedResponses {
    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        event.authorization_request().map_or(Ok(()), |request| {
            required(
                request
                    .oidc()
                    .is_some_and(|oidc| oidc.response_jwt.is_some()),
                refusal::SIGNED_RESPONSES,
            )
        })
    }
}

struct SecureLogout(bool);

impl PolicyExecutor for SecureLogout {
    fn check(&self, event: &PolicyEvent<'_>) -> Result<(), &'static str> {
        let (PolicyEvent::Configure { client, .. } | PolicyEvent::Logout { client, .. }) = event
        else {
            return Ok(());
        };
        required(
            self.0
                || setting(client, |settings| {
                    settings.frontchannel_logout_url.is_none()
                }),
            refusal::FRONTCHANNEL_LOGOUT,
        )
    }
}

struct SecretRotation {
    lifespan: Duration,
    grace_period: Duration,
    renewal_window: Duration,
}

impl SecretRotation {
    /// `secret` with an expiry, or replaced by `setup`'s fresh secret when it has expired or,
    /// in dynamic client updates, expires within the renewal window. Unchanged when the periods
    /// overflow timestamps.
    fn renewed(&self, secret: ClientSecret, setup: &Setup<'_>) -> ClientSecret {
        let now = setup.now;
        let renewing = setup.context == UpdaterContext::RegistrationAccessToken;
        let Some(expiry) = later(now, self.lifespan) else {
            return secret;
        };
        let fresh = StoredSecret {
            hash: setup.fresh_secret.clone(),
            expires_at: Some(expiry),
        };
        match secret.current.expires_at {
            None => ClientSecret {
                current: StoredSecret {
                    expires_at: Some(expiry),
                    ..secret.current
                },
                ..secret
            },
            Some(expires_at) if expires_at <= now => ClientSecret {
                current: fresh,
                ..secret
            },
            Some(expires_at)
                if renewing
                    && earlier(expires_at, self.renewal_window).is_some_and(|at| at <= now) =>
            {
                match later(now, self.grace_period) {
                    Some(grace_until) => secret.rotate(fresh, grace_until),
                    None => secret,
                }
            }
            Some(_) => secret,
        }
    }
}

impl PolicyExecutor for SecretRotation {
    fn configured(&self, client: Client, setup: &Setup<'_>) -> Client {
        match client.authentication.clone() {
            ClientAuthentication::ClientSecret(secret) => client.with_authentication(
                ClientAuthentication::ClientSecret(self.renewed(secret, setup)),
            ),
            _ => client,
        }
    }

    fn check(&self, _: &PolicyEvent<'_>) -> Result<(), &'static str> {
        Ok(())
    }
}

fn later(at: Timestamp, period: Duration) -> Option<Timestamp> {
    TimeDelta::from_std(period)
        .ok()
        .and_then(|period| at.checked_add_signed(period))
}

fn earlier(at: Timestamp, period: Duration) -> Option<Timestamp> {
    TimeDelta::from_std(period)
        .ok()
        .and_then(|period| at.checked_sub_signed(period))
}
